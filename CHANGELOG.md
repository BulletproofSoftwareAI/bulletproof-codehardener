# Changelog

All notable changes to Code Hardener are recorded here. Versions follow
[semver](https://semver.org/). `backend/package.json` is the single version source;
every other manifest matches it (enforced by `backend/src/version-consistency.test.ts`).

## 0.5.0 — 2027-01-01: database changes apply themselves, dismissals per branch, published dashboard image

**Before you upgrade,** make a backup ([Administration Guide, 8.1](docs/ADMIN-GUIDE.md#81-database-backup)):

```bash
docker compose exec -T postgres pg_dump -U codehardener -Fc codehardener > before-0.5.0.dump
```

With the PostgreSQL of the Helm chart (`<release>` and `<namespace>` are yours; other names if you set
`postgresql.auth`):

```bash
kubectl exec -n <namespace> <release>-codehardener-postgresql-0 -- \
  pg_dump -U codehardener -Fc codehardener > before-0.5.0.dump
```

With `docker-compose.prod.yml` or an external database, use that server's own backup. Then upgrade: the commands for
Docker Compose are in the README under [Versioning and upgrades](README.md#versioning-and-upgrades). There is nothing
to run by hand for the database. If `CH_VERSION` is set in `.env`, set it to `0.5.0`. `docker-compose.prod.yml` builds its images
and does not download them, so run `docker compose -f docker-compose.prod.yml build` before you start it. These things
behave differently:

- **The database step can stop the start.** If a database change fails, `backend` and `scanner` do not start.
  `docker compose logs migrate` names the file, the error and what to do. The database user must be allowed to create
  and change tables: 0.4.0 started without that, 0.5.0 does not. A user that is not a superuser but has `BYPASSRLS`
  also needs `CREATEROLE` if `010b_row_level_security.sql` is not in the database yet, because that file creates a
  role. For a user with neither, that file is skipped. On Helm the same failure fails the schema Job,
  and with it `helm upgrade`. On a database that has all changes of 0.4.0 the step only adds the table
  `applied_migrations`.
- **On Helm the upgrade changes the database.** The 0.4.0 chart created it without the tables `sso_configurations`
  and `saml_assertion_replay` and without the row level security policies (`projects_tenant_isolation` and others).
  The schema Job now applies `010b_row_level_security.sql`, `019_sso_gdpr_tables.sql` and
  `024_saml_replay_protection.sql`. Make the backup first.
- **A dismissal now counts only for the branch it was made on.** At the next scan of a branch these findings are
  open again, and the quality score of that scan can be lower: findings you dismissed only on another branch,
  including the copies older releases made from there or through it, and findings you dismissed in a scan
  started over MCP, because those scans did not store their branch. Dismiss them there again. No stored
  finding is changed. A read-only query lists them: [Administration Guide, 6.5](docs/ADMIN-GUIDE.md#65-dismissals-and-branches).
- **`docker compose up -d` now downloads the dashboard image.** If you set `DASHBOARD_DEV_MODE=true` or your own
  dashboard build arguments, run `docker compose build dashboard` first, or those settings are lost. If you built
  the dashboard with an address that starts with `//`, write the full address (`https://…`): the dashboard no
  longer starts with the short form.
- **The branch name `HEAD` is refused,** as git does. Name the branch.

**To go back to 0.4.0** with Docker Compose, in the clone directory. If `CH_VERSION` is in `.env`, set it to `0.4.0`.
Then:

```bash
docker compose stop backend scanner dashboard
git checkout v0.4.0
docker compose build dashboard     # 0.4.0 has no published dashboard image
docker compose up -d
```

With `docker-compose.prod.yml`, add `-f docker-compose.prod.yml` to each `docker compose` command and build everything:
`build` without `dashboard`.

0.4.0 does not use the table `applied_migrations`, so a database that came from 0.4.0 can stay as it is, with the scans
made since. If `docker compose logs migrate` showed a line `migrate: applied …`, or you want the data from before the
upgrade, put the backup back after `git checkout`: [Administration Guide, 8.2](docs/ADMIN-GUIDE.md#82-database-recovery)
with `before-0.5.0.dump`. That deletes everything stored since the backup. Compose may name the old `migrate` container
an orphan; it has ended and does nothing. The n8n scan workflows of 0.5.0 do not work with 0.4.0: switch them off.
On Helm, `helm rollback` leaves the database as it is; this was not tried on a cluster.

**If you imported an n8n scan workflow:** delete the old scan orchestrator and the old templates in n8n and import
the new files. Create the credentials their canvas notes name, and activate them. The orchestrator's webhook now
needs a header, and it answers when the scan is finished. For the three GitHub templates, set the content type
`application/json` on the GitHub webhook, and the same secret there and in the n8n credential. They need an n8n whose
Crypto node has version 2: 2.47.7 has it, 1.123.0 does not; other versions were not checked. Installs that do not use n8n need to do nothing.

### Added

- **Database changes are applied and recorded by themselves,** at every start and upgrade. A new one-shot
  Compose service `migrate` and the Helm schema Job run `scripts/migrate.sh`. It runs each file in
  `postgres/migrations/` once, in one transaction, and records it in the new table `applied_migrations`. On an
  existing database it first records the changes that are already there. Before, `init` ran every file at every
  start and ignored the errors, and the Helm Job did not change an existing database. If you start services by
  name, `migrate` starts with `backend` and `scanner`.
- On an external database whose user is bound by row level security, `010b_row_level_security.sql` is skipped
  with a message: that user would see no data.
- **`POST /internal/scans` and `GET /internal/scans/:id`** start a scan and read its state with the internal API key.
- **The dashboard image is published** as `codehardener-dashboard`, like the backend and scanner images.
- **Published images are scanned and signed.** The release workflow scans every image on both platforms before it
  publishes any of them, and a HIGH or CRITICAL finding stops the release. Only operating-system packages without a
  fix are reported and do not stop it. Each image has a cosign
  signature, and an SBOM per platform. The digests, SBOMs and checksums are on the release page. Images up to 0.4.0
  were published without this scan and without a signature.
  How to check an image: [Installation guide](docs/INSTALL.md#check-the-signature-of-an-image).
- **`DASHBOARD_API_URL`** (Helm: `dashboard.apiUrl`) sets the API address that the browser uses.

### Changed

- **A dismissal applies to one branch.** It was carried to the next scan of every branch of the project. It is
  now carried only to later scans of the same branch. A copy made from another branch, or that came
  back through one, is not carried on, unless someone dismissed the finding again on this branch. A merge does not carry a dismissal.
- **Scans started over MCP store the branch they clone** (`main`, or the base branch of a diff scan), and so does
  the retry of a scan without a branch. What they scan is unchanged.
- **`make db-migrate` runs the new script.** It ran `init.sql` again.
- **The n8n scan workflows check who calls them.** The templates refuse a request without a valid GitHub
  signature or that is not JSON, and the orchestrator one without your header. Keys are n8n credentials, no longer environment
  variables with a default. All four are imported switched off.
- **The dashboard reads the API address when it starts,** not when its image is built. An address that is not
  usable stops the start, with the reason in the log. An image built with `NEXT_PUBLIC_API_URL` keeps its address.

- **Version 0.5.0** in every manifest, the Helm chart and the SDKs; `docker-compose.yml`
  and `docker-compose.scanner-extended.yml` pull `:0.5.0` by default.

### Fixed

- **The n8n scan workflows start real scans.** The three templates (pull request, push, new branch) and the scan
  orchestrator put a scan on the queue, so the scanner service checks out the code and the findings get the same
  triage, enrichment, score and attestation as any other scan. They asked the backend to scan, which has no
  scanner programs. They have been tested against the backend's routes, not in n8n.
- **Every branch name git accepts can be scanned, up to 1024 characters,** such as `fix/#123`, `user@feature` or `c++`.
  They were refused. Two limits remain: a GitHub push is accepted up to 255 characters including `refs/heads/`, and
  a scan of a name longer than 100 characters cannot be retried, so start a new one.
- **A scan started by a GitHub push checks out the pushed branch.** It asked git for `refs/heads/<name>`, which
  `git clone` refuses, so the scan failed.
- **A scan cancelled while it waits is not run.** The worker ran it anyway. One that is cancelled while it runs
  and then fails stays cancelled and is not tried again.
- **The documentation no longer calls n8n the scan orchestrator.** n8n starts scans; the scanner service runs them.
- **Packages with known vulnerabilities are updated:** cross-spawn 7.1.2 (CVE-2026-137197, CVE-2026-137198,
  CVE-2026-137199), and js-yaml 3.15.3 and 4.3.3 (CVE-2026-162278), in the backend and the scanner images. The
  published backend image of 0.4.0 has cross-spawn 7.0.6 and js-yaml 3.15.2. Only in the scanner images: Go 1.27.5,
  golang.org/x/net 0.64.0, klauspost/compress 1.20.2, containerd 2.2.10 and 2.3.7, go-openapi yamlutils 0.27.1,
  ws 7.5.16 and 8.23.4, parse5 8.1.1, tar 8.1.10 (for cdxgen), node-forge 1.4.5 (for newman), grype 0.124.0,
  syft 1.58.0 and poutine 1.1.7.

## 0.4.0 — 2027-01-01: ffuf keeps protected pages, KEDA scaling removed from the Helm chart

**Before you upgrade a Helm install:** the chart no longer has `scanner.keda`. If you turned it on, set the number of
scanner pods with `scanner.replicaCount`.

### Fixed

- **ffuf no longer hides protected pages.** Its auto-calibration removed every 401 page on a server that
  protects all paths starting with `admin` or `.ht`, and did not count them. ffuf now first asks for a few
  made-up paths; only results with the same status and the same size as those answers are left out, and they are
  counted. If those answers differ in size, are HTTP 429 or 5xx, or all have a status ffuf does not report
  (such as 400 or 308), the scan is reported as incomplete.
- **conftest: no matching file is a skip.** It was reported as a clean run.
- **Socket: no more wait on a prompt.** The scan runs without questions, and a run stopped at its time
  limit says so. It was reported as "Command failed".
- **The scan worker waits up to two minutes for the database** in place of exiting at once, so a new
  install does not restart it.
- **The three n8n templates (pull request, push, new branch) are labelled examples.** They do not check
  out or scan the code and store no findings. The documentation says that the scan orchestrator workflow
  cannot scan either. The pull-request template's event filter now matches, and it makes one call per scanner
  of the `pr` profile (before: one call for `all`, which is refused).
- **Every AI stage records the model that answered,** also with an API key. The vulnerability scan,
  triage and patch stages recorded none.

### Removed

- **Helm: automatic scaling with KEDA (`scanner.keda`).** It could not see waiting scans. The number of
  scanner pods is `scanner.replicaCount`. Remove the setting from your values.

### Changed

- **The Helm chart is labelled experimental.** It has been run on one small cluster only.
- **New overview picture, briefing and slide deck.** They describe 0.3.0 (before: 0.2.2). The video is still the one for 0.2.2.
- **Version 0.4.0** in every manifest, the Helm chart and the SDKs; `docker-compose.yml`
  and `docker-compose.scanner-extended.yml` pull `:0.4.0` by default.

## 0.3.0 — 2026-12-29: opengrep works without internet, four fixes

opengrep now uses rules built into the scanner image in place of semgrep's online registry.
**Before you upgrade:** the built-in set has fewer rules, with other rule ids, so findings
and suppressions made for registry rules do not carry over.

### Fixed
- **opengrep finishes without internet.** It downloaded semgrep's registry rule packs on every
  scan, so on a scanner network without internet it wrote no report and always failed. Both
  scanner images now carry a pinned rule set (GitLab sast-rules v2.10.2: 425 files under MIT,
  Apache-2.0 or LGPL-3.0, recorded in `NOTICE`), fetched at build time and checked against its
  SHA-256. The build fails if a planted flaw is not found without a network. A scan contacts
  neither semgrep.dev nor its metrics host.
- **A missing, empty, partial or altered baked rule set fails the scan.** semgrep skips an empty
  rules directory when a custom rule file loads, which would read as a clean scan. The image now
  carries a manifest (files, rules, SHA-256 over both) that is checked before every scan, and a
  scan also fails when semgrep does not list every baked rule as loaded, whatever custom rules
  loaded beside them.
- opengrep's `rulesEvaluated` is the number of rules semgrep loaded, also for a clean scan. It was
  the number of different rules among the findings.
- A CWE that a semgrep rule writes as one string is kept whole.
- **Playwright: a report that cannot be read is an error, never a clean pass** (#13). A missing, empty
  or unreadable report was returned as a run with no findings.
- **`POST /api/v1/scans` accepts every pipeline profile** (#12). `ai-code-quality`, `database`, `chaos`,
  `pr`, `pre-commit`, `compliance`, `usability` and `unit-test` were refused with 422.
- **Helm: the backend and scanner pods share one attestation signing key** (#11), so attestations the
  scanner signs verify on the API. The chart makes the key in its own Secret, or uses yours
  (`attestation.signingKey.existingSecret`).
- The AI vulnerability scan says how many focus areas it left out past `LLM_SCAN_MAX_FOCUS_AREAS` (#14).

### Changed
- semgrep is pinned to 1.189.0 with its dependencies locked by hash; the image build took the newest
  release before. The build also counts the baked rules per licence and fails on an unknown one.
- opengrep no longer uses semgrep's registry packs on any installation. The baked set has fewer
  rules and other rule ids, so findings and suppressions made for registry rules do not carry
  over. `/configs/semgrep-rules.yml` is still read.
- **Version 0.3.0** in every manifest, the Helm chart and the SDKs; `docker-compose.yml`
  and `docker-compose.scanner-extended.yml` pull `:0.3.0` by default.

## 0.2.3 — 2026-12-14: security fixes, published images that carry them, three scanner fixes

0.2.2's published backend and scanner images were built before the fixes below, so an
install that followed the README ran without them. 0.2.3 publishes images that carry them
(`CH_VERSION` now defaults to `0.2.3`) and fixes the three scanner faults the README
listed for this release.

### Security
- **The first CodeQL (security-extended) scan's findings are fixed** (#6). Among them:
  GitHub owner, organization and repository names are checked and percent-encoded before
  they reach an api.github.com path, so a name such as `../user` can no longer send the
  user's OAuth token to another API endpoint; `POST /test-generator/analyze-code` confines
  `repositoryPath` to `HOST_CODE_DIR`; files the scanners read are opened once and checked
  with `fstat` (no check-then-read race); the compound-prompt patterns no longer take
  polynomial time (50,000 spaces: 18 s to milliseconds); `/scanners/execute` runs only
  entries of the scanner map; decryption and settings errors are redacted before they are
  logged. 20 of the new test cases fail against 0.2.2.
- **The dashboard is built with Next.js 16.5.0** (#7), which carries the fix for the
  critical React Server Components advisory GHSA-xqc2-xf4c-x3h3 (CVE-2026-126187).
  Rebuild the dashboard: `docker compose build dashboard && docker compose up -d dashboard`.

### Fixed
- **trivy's own license lists are kept.** A list in a trivy config replaces trivy's own,
  and `scanner-configs/trivy.yaml` named only this product's additions, so every license
  trivy itself classes forbidden or restricted that they did not name was reported as
  `unknown`, severity info. Measured with trivy 0.76.2, one package per license: WTFPL,
  CC-BY-NC-4.0, OSL-3.0, Sleepycat, LGPL-2.1-only and LGPL-3.0-or-later were `unknown`.
  The lists are now trivy's own plus the additions: WTFPL and CC-BY-NC-4.0 forbidden
  (CRITICAL), OSL-3.0 and Sleepycat restricted (HIGH). LGPL stays off the restricted list,
  as before, and is now reciprocal (MEDIUM, weak copyleft) instead of `unknown`. The
  `trivy.license-lists-replaced` entry now appears only for a config whose lists drop some
  of trivy's own, and names them. Tests: `trivy.license-lists.test.ts`.
- **license-finder no longer reports the scanned project as one of its packages.** Its NPM
  manager lists the project itself (`root,1.0.0,unknown` for a `package.json` that names
  no license), which became a medium "unknown license" finding about the project's own
  licence. The row whose name and version match the root `package.json` is dropped.
- **PHPStan is in both scanner images.** Its install step asked Alpine 3.23 for `php82`,
  which it does not carry, hid the error and linked a binary under `/root` that the
  `scanner` user cannot read, so no image had PHPStan and every PHP project's scan reported
  it as errored. The images now carry PHP 8.4 and the PHPStan 2.3.7 release phar, pinned
  by SHA-256 (signature checked when the pin was taken); a failed install fails the build,
  and the image self-test requires `phpstan --version`. Tests: `phpstan.image.test.ts`.

### Changed
- **Version 0.2.3** in every manifest, the Helm chart and the SDKs; `docker-compose.yml`
  and `docker-compose.scanner-extended.yml` pull `:0.2.3` by default.
- **CI:** CodeQL code scanning (actions, go, javascript-typescript, python) on push, pull
  request, weekly and on demand (#4); the published GitHub Action's `upload-sarif` moves
  from CodeQL Action v3, deprecated in December 2026, to v4.39.3 (#5). Consumers of the
  action need no change.
- **Action for existing installs:** `docker compose pull backend scanner`, then
  `docker compose build dashboard`, then `docker compose up -d`. No database migration.

## 0.2.2 — 2026-11-30: AI transports that work on any install

In 0.2.1 the AI stages could not run on an install other than the maintainer's: the
compose file pinned `ANTHROPIC_API_KEY` to `""`, and the only other transport was a
macOS launchd job on the host. This release ships two transports, turns neither on,
and lets the operator choose. Guide: `docs/AI-TRANSPORTS.md`.

### Published images (install without building)
- **Release images on GHCR**, built by `.github/workflows/release-images.yml` when a `v*`
  tag is pushed, for linux/amd64 and linux/arm64, tagged `:0.2.2` and `:latest`:
  `ghcr.io/bulletproofsoftwareai/codehardener-backend`, `codehardener-scanner` and the
  opt-in `codehardener-scanner-extended`.
- **`docker compose up -d` pulls instead of building.** `backend`, `scanner`, `repo-runner`
  and `repo-egress` (and the scanner-extended override) now name those images
  (`${CH_IMAGE_REGISTRY:-ghcr.io/bulletproofsoftwareai}/codehardener-<name>:${CH_VERSION:-0.2.2}`)
  and keep their `build:` blocks, so `docker compose build` still builds from source.
- **The dashboard image is not published in 0.2.2.** The Next.js it is built with
  bundles a React affected by the critical advisory GHSA-xqc2-xf4c-x3h3; its image is
  held until a stable Next.js release carries the fix. Compose builds the dashboard
  locally (about 2 minutes); the CLI, REST API and MCP server need no dashboard.
- **Action for existing installs:** none required. To switch a from-source install to the
  published images, `docker compose pull backend scanner` then `docker compose up -d`.

### Added
- **`llm-runner`, an optional container for the subscription route** (`llm-runner/Dockerfile`,
  compose profile `llm-runner`). It holds the Claude Code CLI at one pinned version,
  unmodified and checksum-verified at build, behind the existing bridge protocol
  (`scripts/claude-bridge.mjs`). The operator signs in with their own Claude subscription
  (`claude setup-token`, `CLAUDE_CODE_OAUTH_TOKEN`); that variable is declared on this
  service only. No host port, a dedicated network shared only with `scanner`, non-root,
  read-only root filesystem, all capabilities dropped. For self-hosted installs only.
- **`LLM_TRANSPORT`** (`api-key` | `runner`) and one shared rule for every AI stage
  (`backend/src/services/scanners/llm-transport.ts`): a transport is used only when
  `LLM_TRANSPORT` names it and it is configured. With the setting empty nothing runs, even
  if a key or runner URL is present (Compose also passes variables exported in your shell);
  the scan then says a transport is configured but none is chosen. There is no fallback
  from one transport to the other. An unknown value refuses to start.
- **Skip reason `llm_transport_misconfigured`**, shown in Scanner Coverage with a hint
  naming the fix (types, quality-score gap list, OpenAPI, dashboard).
- The bridge reports a missing or rejected sign-in as one fixed, actionable message, and
  refuses a result the CLI marks as an error instead of returning it as an answer.

### Changed
- **Scanner tool refresh (pinned 2026-11-20, 14-day cooldown cutoff 2026-11-06).** Every
  pinned tool with a newer release past the cooldown moved to it:
  - Go tools, built from source (`backend/scanner-go-tools/tools.txt`): gosec 2.30.0,
    trivy 0.76.2, grype 0.121.2, syft 1.57.0, cosign 3.1.4, opa 1.22.1, vale 3.26.0.
  - Release binaries, now all SHA-256-pinned to the release's published digests: PMD 7.29.0
    (bundles guava 33.7.2, so the guava jar swap is gone), hadolint 2.15.1 (assets renamed
    to `hadolint-linux-<arch>`), typos 1.52.0, lychee 0.24.2, dotenv-linter 4.0.0,
    cargo-audit 0.22.2, dalfox 3.2.4.
  - npm CLI 11.21.2, which bundles undici 6.29.1, so the in-place undici swap is gone (an
    assertion keeps the version). npm 12 is deliberately not taken: it blocks dependency
    lifecycle scripts and git/URL dependencies by default, which would change how stryker,
    knip and jest install a scanned project.
  - npm tools (`backend/scanner-tools`, lockfile regenerated with `--before=2026-11-06`):
    @axe-core/cli 4.14.0, pact-cli 18.10.9, @socketsecurity/cli 1.14.0 (the 2.x releases
    are 2025 builds the registry marks "bad build"), spectral-cli 6.17.0, artillery 2.0.34,
    eslint 10.14.0, eslint-plugin-security 4.2.1, jscpd 5.4.2, mocha 12.0.3 (the `diff`
    override is now a floor, `>=8.0.4`: mocha 12 needs diff 9), oxlint 1.91.0,
    selenium-webdriver 4.52.0. `npm audit` on the lockfile: 62 → 19 advisories, 0 high.
  - Extended-image npm tools (`backend/scanner-extended-tools`): cdxgen 12.9.0, pa11y
    10.0.0, pa11y-ci 5.0.0. pa11y 10 / pa11y-ci 5 are on puppeteer 25 → @puppeteer/browsers
    3.x, which no longer pulls extract-zip; only backstopjs (puppeteer 22) still does.
  - Python (hash-locked, cooldown caps in the `.in` files as before): coverage 7.17.2,
    pytest 9.2.0, ruff 0.17.4, sqlmap 1.10.11.
  - Not moved, and why: scancode-toolkit stays 32.0.2 (32.5.0 hard-requires
    `extractcode[full]`, whose native extractcode-7z / extractcode-libarchive ship only
    manylinux x86_64 wheels, so it cannot install on Alpine); npm 12 (above); nuclei,
    gitleaks, conftest, dockle, poutine, scorecard, kubeconform, kube-linter, actionlint,
    ffuf, ZAP, bandit, mutmut, newman and backstopjs are already on their newest eligible
    release.
  - **go 1.27.4 for the `gotools` stage, a recorded cooldown exception** (operator ruling
    2026-11-20; 1.27.4 was released 2026-11-10). The trivy DB of 2026-11-19T19:04Z added
    HIGH stdlib CVE-2026-97054 to every binary built with go 1.27.3 (24 rows in the default
    image, the `release/0.2.2` image included), fixed only in 1.27.4 / 1.26.11. The build
    now fails unless `go version` reports go1.27.4.
  - **`@axe-core/cli` uses selenium-webdriver 4.52.0** through a scoped override. It
    nested its own 4.47.0, whose bundled `selenium-manager` carries Rust `zip` 8.6.0 (1
    CRITICAL, 3 HIGH: CVE-2026-115905, -115907, -115908, -115909). 4.52.0 is past the
    cooldown but outside the CLI's `~4.47.0` range, so it was proven live in the built
    image: `axe` with the adapter's argv and the compiled `runAxeCore` both report the 7
    violations of a test page.
  - **image-risk, trivy DB of 2026-11-19T19:04Z:** the default scanner image passes (exit 0,
    0 blocking, 0 accepted); scanner-extended fails by design with the same 16 disclosed
    rows as on 2026-11-13 (`docs/SECURITY-ACCEPTED-RISK.md`).
- **dalfox 3 (a Rust rewrite).** It is no longer built in the `gotools` stage: the static
  musl release binary is installed instead (with it went the echo/v4 floor, which no other
  tool links). dalfox 3 has no headless browser: DOM-based XSS is found by static analysis
  of the page's JavaScript (`A` findings, medium), alongside verified (`V`, high) and
  reflected (`R`) findings; each keeps dalfox's own severity. The adapter runs `dalfox scan <url>` once; the v2
  `--skip-headless` retry and the panic handling are gone with the headless engine. Run
  evidence now comes from the report's own `meta.target_summary` (`findings` / `clean` /
  `skipped` with an `error_code`, `incomplete`) instead of v2's log lines; a v2-style array
  report is refused. Fixtures and tests are real dalfox 3.2.4 output (a clean page, a
  reflecting page, a DOM-XSS page and a closed port).
- **dotenv-linter 4.** Files are passed after the `check` subcommand (`check --plain --
  <files>`); the bare `dotenv-linter <files>` of 3.x is a usage error in 4.x (exit 2,
  measured). An exit other than 0/1 is now an error, a run without dotenv-linter's own
  `Found N problems` / `No problems found` summary is an error, and a summary count that
  differs from the problem lines read is `analysis_incomplete`.
- **jscpd 5 (a Rust engine).** `--debug` now prints the merged config and lists no files,
  so the left-out accounting no longer reads a listing: files a .gitignore leaves out are
  counted as the difference in files compared with and without `--no-gitignore`; jscpd's
  own default size limit is now 1 MB (counted from the scan listing); v4's per-file
  1,000-line limit no longer exists, so `jscpd.file-lines` is gone. A report is written on
  every run; one that compared no file and says so ("analyzed no files") is
  `no_matching_files`. Re-measured: configs planted in the scanned tree are still ignored
  (private working directory, empty `--config`).
- **`ANTHROPIC_API_KEY` is passed through** to `backend` and `scanner` (`${ANTHROPIC_API_KEY:-}`)
  instead of being pinned to `""`. It is still empty unless you set it.
- **`CLAUDE_BRIDGE_URL` has no default.** It was `http://host.docker.internal:7010`, so
  every install counted as "bridge configured". Set it to `http://llm-runner:7010` to use
  the runner.
- **Transport order is the same everywhere.** Finding verification used to try the bridge
  first while the other stages tried the API key first.
- **The bridge no longer blanks `ANTHROPIC_API_KEY`** in the environment it gives the CLI.
  It passes its environment through unchanged; the CLI's own precedence applies.
- The bridge passes one fixed `--settings` argument that turns off the built-in plugins
  CLI 2.1.325 loads by default. The isolation check is unchanged and still refuses a call
  if any plugin is reported.
- With no transport configured, the AI stages report "No AI Transport Configured" and name
  both routes. The consent disclosure text is now version `sec-035-v2`.
- **Nothing hidden: a scan result shows what was left out by default, by which rule, and
  why.** Every default exclusion, cap on results, rule switched off by a tool's own
  default and automatic dismissal that remains in the product is now in the scan result.
  - Each scanner's result carries `evidence.leftOut`: one entry per rule with what was left
    out, why the default exists, where the rule lives (a shipped config key, an adapter
    argument, the tool's own default, or the pipeline) and a count measured in that scan
    (files in the target, or results in the tool's output). A count that cannot be measured
    is given as "not counted" with the reason; nothing is estimated. A rule that matched
    nothing is listed with count 0.
  - A finding that a default rule sets aside (an allowlisted path, an allow comment, a
    low-confidence license match) is stored as a dismissed finding with the reason
    `[Auto] Default exclusion <rule>: <why> (<source>)` instead of being dropped. It never
    counts as open and is listed with the scan's dismissed findings.
  - A dismissal carried forward from an earlier scan names that scan, its date and the
    original reason. A finding that was marked fixed is not carried forward.
  - A dismissal carries forward only to a finding of the same scanner, rule, file and
    line, or once to the same code after its line shifted (the snippets must be equal).
    Until now it matched any line of the file, so dismissing one finding dismissed every
    later finding of that rule in the file. A finding without a line still matches by
    file. The carried reason says how it matched. A decision that moved to a new line no
    longer also stays at the old one.
  - Duplicate findings dropped at intake, and the directories the file inventory does not
    walk, are counted in the scan result.
  - The scan API returns `evidence.leftOut` per scanner and `pipelineLeftOut` for the
    pipeline's own steps; dispositions are broken down by origin. The Markdown, PDF, SARIF
    and GitLab SAST reports have a "Left out by default" section, and the dashboard shows
    the list on the scan page with the reason next to every dismissed finding.
  - The signed attestation carries the list. New attestations use predicate
    `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3`: per scanner or pipeline stage and rule, the count
    (or "not counted"), the unit and where the rule lives; the findings dismissed by a
    default rule, per rule; and any malformed entries that were dropped. The explanatory
    texts (`what`, `why`) and examples are not signed; they are on the scan. Attestations
    signed as v1 or v2 still verify and are shown as their own version. The dashboard's
    attestation page lists what the signed attestation says was left out.
- **A "no tests found" finding is no longer raised for a project whose tests are deeper
  than four directories.** The pre-checks of ruff, oxlint, phpstan, lychee, hadolint,
  dockle, dotenv-linter, pitest, jest, stryker, hypothesis, c8, fast-check, locust,
  artillery and aflpp look at the whole target.
- **Four noisy rules tuned (operator ruling 2026-11-29, "Tune all four").** Together they
  were 63% of all open findings across the dogfood projects. Every finding is still
  reported, and every rule id is unchanged:
  - **bandit B101 (assert_used)** in test files is reported dismissed, with the rule
    `bandit.b101-test-files` as its reason, and counted under "Left out by default". A test
    file is one in a `tests/` or `test/` directory (at any depth), or named `test_*.py`,
    `*_test.py` or `conftest.py`. Nothing else counts as one (`testing/`, `test_utils/`,
    `tests.py` do not). B101 in any other file stays open at bandit's own severity.
  - **vale `Vale.Spelling`** is `info` (it was `medium`). vale's own level stays in the
    finding's metadata. When the repository's `.vale.ini` is not used (no
    `CODEHARDENER_RUN_REPO_CODE=1`), the words its vocabulary accepts are still not
    reported as misspellings. The adapter reads only `StylesPath` and `Vocab` from the
    `.vale.ini`, as text, and copies only `<StylesPath>/config/vocabularies/<name>/accept.txt`
    into the run's own config. Nothing else from the repository config reaches vale: no
    `Transform`, styles, scripted rules, `Packages` or `reject.txt`. A path outside the
    repository, an unsafe name and any symlink are not read. `Vale.Terms`, which a
    vocabulary would also turn on, stays off. If vale cannot read the vocabulary as
    patterns, the scan runs again without it. The words used, and anything not loaded,
    are shown in the result (`vale.repo-vocabulary`, the scanner's configuration).
  - **keploy KEPLOY-001 (untested API endpoint)** is `info` (it was `high`): it is a hint
    about test coverage, not a vulnerability. An open one no longer caps the score at 800
    and does not count toward "zero open" (see below).
  - **deepeval DEEPEVAL-003 (dead or unreachable code)** is `info` (it was `medium`).
- **Python test runs: the operator's rulings of 2026-11-29 on the scanner failures of the
  first 0.2.2 full scans.**
  - **mutmut: a suite that is red on its own is an incomplete analysis, not a failed
    scanner.** When mutmut cannot run the suite and the plain `pytest` run is red too, the
    result is the `analysis_incomplete` skip ("mutmut needs a passing suite"; the pytest
    scanner reports those tests). A suite that passes on its own and fails only under
    mutmut is still a failed scanner, so a fault of the adapter stays visible.
  - **Per-project test-run extras.** A test run (pytest, mutmut, hypothesis) still installs
    the project with `test,tests,testing,dev`; a project can name more
    (`pythonTestExtras` on `PATCH /projects/:id`, or "Python Test Extras" on the project's
    Scan Context card), for example `server`. Names must be PEP 508 extra names of at
    most 64 characters, at most 8.
  - **Per-project pytest time limit.** `pytestTimeoutSeconds` (60-1800, default 600), on
    the same API and card. The pipeline's limit for the pytest scanner follows it (the
    setting plus 120 s, never below `SCANNER_TIMEOUT_MS`); with the default it is 720 s as
    before. A suite stopped at the limit says how to raise it.
  - **Requirements one directory down.** When the repository root has no
    `requirements.txt`, a test run also installs each `<dir>/requirements.txt` exactly one
    level down (by directory name, at most 8; hidden directories, installed packages and
    symbolic links are not followed). The scanner's evidence lists every file installed.
  - **No build for the image is named.** When pip prints "from versions: none", the
    failed scanner's error says that no build of the named package exists for this
    Alpine (musl) image (the same line is printed for a package the index does not have).
    It stays a failed scanner. Not said when pip could not reach the index.
  - Migration `031_project_test_run_settings.sql` (and `postgres/init.sql`) adds the two
    columns with CHECK constraints that hold the same bounds.
- **"Zero open" counts open findings of severity low and above (operator ruling
  2026-11-29, "Exclude info from done").** Info findings stay open, listed and counted, as
  "informational", next to the open count. The definition is in one place
  (`backend/src/services/assurance/open-findings.ts`; the dashboard's copy is
  `dashboard/src/lib/open-findings.ts`). The home page's Open Findings headline, the
  findings-count badge, the Markdown report's new "Needs work" row and the Open Findings
  lines of the scan, project and summary PDFs count low and above. Info findings do not
  fail an analyzer (scan page and scan PDF: an analyzer with only info findings is Pass),
  do not keep a file from "Clear", and do not stop the scan PDF's ALL CLEAR banner, which
  then says how many informational findings are listed. The API adds fields
  and changes none: `openActionable` and `openInformational` on `GET /scans/:id` (and the
  scan list), `GET /projects/:id/stats` and the MCP `codehardener_status` tool;
  `openActionable` on each of a scan's `scannerResults` and `filesScanned`;
  `actionable`, `informational` and `info` on the dashboard summary's `openFindings`;
  `open_actionable` and `open_informational` on the project JSON report. Every existing
  `total` and `open` still counts every open finding, info included, and the signed
  attestation is unchanged (it carries each severity). No finding's status changes.

### Deprecated
- **The launchd host bridge** (`scripts/install-claude-bridge-launchd.sh`) is legacy and
  unsupported. No shipped file points at the host any more.

### Fixed
- **cargo-audit was never installed.** Its release assets carry the version
  (`cargo-audit-<target>-v<ver>.tgz`); the old URL left it out, 404'd, and the install's
  `|| echo` hid that, so the image had no cargo-audit on either arch (`cargo-audit: not
  found` in the running 0.2.2 scanner). 0.22.2 now installs on x86_64, SHA-256-pinned.
  Upstream ships no aarch64 musl build, so arm64 images still go without it and the
  adapter reports an error there, never a clean run.
- **dotenv-linter was missing from arm64 images.** 3.3.0 published no aarch64 musl asset;
  4.0.0's `alpine-aarch64` build installs on both arches.
- **Scanner failures found in the first 0.2.2 full scans (23 repositories, 2026-11-16).**
  Each cause was reproduced in the scanner image before it was changed.
  - **spectral, newman, RESTler, pact: an auto-detected file is passed at its real path.**
    The detector returns absolute paths and these adapters put `/scan-target/` in front
    again, so every auto-detected OpenAPI spec failed spectral ("No files found to lint")
    and every auto-detected Postman collection failed newman ("collection could not be
    loaded").
  - **mutmut: the tests find the rest of their project.** mutmut runs the suite in its own
    copy (`mutants/`), which held only the source paths and `tests/`. A test that reads
    another file of its project (a changelog, a script directory) failed there and no
    mutant was checked. Every top-level file and directory is now copied, except the
    source paths, `.git`, mutmut's own state and installed packages.
  - **mutmut: when it cannot run the suite, the result says which test failed and why.**
    It says whether the suite is red on its own ("mutmut needs a passing suite") or passes
    on its own and fails only as mutmut runs it, and names the test. A project whose code
    is imported as `src.<module>` hits a limit of mutmut 3 itself; that is now reported as
    an incomplete analysis with mutmut's own sentence, not as a failed scanner.
  - **pytest: a suite stopped at the step's 600 s limit says so**, with how far pytest had
    got, instead of printing the step's shell text as the error. The default limit is
    unchanged; a project can set another (see "Changed").
  - **pytest: a test the scanner image cannot run is no longer a failure of the project**
    (operator ruling 2026-11-29, "report as env skip"). A test that fails or errors only
    because the image lacks a program (`/bin/dash`, `docker`, `shellcheck`: a
    `FileNotFoundError` from starting it, a shell's "not found", or the suite's own
    `pytest.fail` "... is not on PATH" / "is not installed") or a second user group (the
    suite's refusal, or a `getgrnam` lookup) is listed as "not runnable in the scanner
    image" (left-out rule `pytest.not-runnable-in-image`, with the program), and the run is
    marked incomplete. The 0.2.2 scan of bulletproofsoftware reported 403 such tests as
    failures. Every other failure is still a finding.
  - **pytest: no "No pytest tests found" (high) for a project whose tests are of another
    kind.** A shell or bats suite, a Python test script pytest does not collect by name
    (`tests/test-gate-contract.py`), or a CI workflow that runs tests now makes pytest not
    applicable (a `no_matching_files` skip naming them) instead of a high finding. A pytest
    configuration and `*_test.py` already made pytest run, and still do.
  - **pytest: a test that errors in set-up keeps its error text.** The finding read only
    the test's call phase, so a fixture error was stored as "errored" and nothing else; it
    now carries the failing phase's error line and traceback start (scrubbed and bounded)
    and says "in set-up".
  - **jest, stryker: `npm install` no longer needs nodejs.org to build a native module.**
    node-gyp downloaded the Node headers, which the repo-runner's egress proxy refuses;
    the step now points it at the headers already in the image
    (`backend/src/services/scanners/npm-install.ts`). A failed install is a failed result
    that quotes npm's own error lines instead of "Command failed: ... 2>/dev/null".
  - **jest: the project's own coverage thresholds no longer cost the test results, and a
    run that writes no report says why.** Jest checks `coverageThreshold` before it writes
    its JSON report; in a project where that check itself throws (jest 29 with `glob`
    overridden to 11), 78 passing tests were reported as "Jest produced no JSON report.
    Ensure jest is configured correctly." The adapter never read the thresholds' outcome
    and now runs with an empty one (`--coverageThreshold='{}'`). Jest's stderr is kept, and
    a run with no report quotes jest's own error line and the file that threw.
  - **stryker: it can load a TypeScript project's `typescript`, and a run with no report
    says why.** Run from npx's cache, Stryker could not import the project's `typescript`
    and stopped before testing a mutant ("Cannot find package 'typescript'"); the scan said
    "Stryker produced no report. Ensure a stryker.conf.js or supported test framework
    exists." Stryker is now installed into the project's copy in the same `npm install`
    (`--no-save`; a project that declares Stryker keeps its own version). Its output is
    kept: a run with no report quotes Stryker's own error, and a run stopped at the 300 s
    limit says so with the number of mutants it had to test. The limit is unchanged, so a
    project with thousands of mutants still does not complete; it now says that.
  - **stryker: its `npm install` is allowed 300 s (was 120 s).** With Stryker added to the
    install, a project whose own install fits in 120 s no longer did: the first scan with
    the change above was stopped at 120.0 s before any mutant was tested. jest's install
    keeps 120 s. A stopped install names the limit that applied.
  - **kube-linter: a Helm chart it cannot render is named, with kube-linter's reason.** A
    chart whose dependencies are not in its `charts/` directory gave "produced no report";
    next to a file that did lint, it was dropped without a word. Both are now an
    incomplete analysis that names the chart. The adapter passes `--verbose` to get the
    reason.
  - **oxlint: a run that lints no file is reported as that.** oxlint prints a sentence
    before its JSON report when every file is ignored, and the adapter read the whole
    output as an unreadable report.
- **pytest installs the project's dependencies where its tests run.** Measured in the
  repo-runner's conditions (read-only root, a session uid, a fresh home per step): the old
  `pip3 install --break-system-packages` step fell back to a user install in its own home,
  and the next step's pytest never saw it, so a suite whose `conftest.py` imports a
  dependency failed with `ModuleNotFoundError` (seen in real scans with `fastapi`). One
  repo-runner step now creates a virtual environment in that step's home, installs the
  requirements files at the root (and in `requirements/`) and, when the project is
  installable (`pyproject.toml` with `[project]`/`[build-system]`/`[tool.poetry]`,
  `setup.py`, or `setup.cfg` metadata beside a `pyproject.toml`), the project itself
  editable with its `test`, `tests`, `testing` and `dev` extras, then runs the suite with
  that environment's python (`backend/src/services/scanners/python-env.ts`). Nothing is
  installed into a system site-packages. A failed install is a failed result that quotes
  pip's own `ERROR:` lines, and the suite is not run. Not installed: PEP 735
  `[dependency-groups]` and Poetry development groups.
- **mutmut runs again: the driver is rewritten for mutmut 3.** The image ships mutmut
  3.8.1, which rejected the 2.x command (`Error: No such option '--paths-to-mutate'`), so
  every Python scan said "mutmut reported no mutants". The driver now writes a `[mutmut]`
  section (`source_paths`, `also_copy`, `do_not_mutate` for test code,
  `use_git_change_detection = false`) into `setup.cfg` of a private copy of the project in
  the repo-runner step's home (a project's own `[tool.mutmut]`/`[mutmut]` is kept), installs
  the project's dependencies as pytest does, runs `mutmut run --max-children 2` there under
  a 1200 s limit, and reads `mutmut results --all true` and `mutmut show` for each survived
  mutant (up to 20): each is a finding at its file and line. The score is detected (killed,
  timeout, caught by type check, segfault) over judged mutants; "no tests" and suspicious
  mutants count as not detected. Tests that cannot run are a failed result quoting
  mutmut's exception and pytest's own error; a run stopped at the limit, or one in which no
  test reaches a mutated function (mutmut 3 does not mutate decorated functions), is
  unknown, not clean. In the default image (no pip) a project that declares dependencies
  is a `tool_not_installed` skip, as for pytest.
- **pytest results that did not finish are not clean.** Exit codes 2, 3 and 4 (interrupted,
  internal error, usage error) are reported as unknown even when some tests passed; the hint
  names the exit code's meaning and pytest's last `INTERNALERROR>` line (measured: a
  conftest hook that raises gives exit code 3 with 0 tests).
- **LicenseFinder lists a Python project's packages again.** Every Python project listed 0
  packages ("pip3 install: did not succeed"). Measured with LicenseFinder 7.2.1: its
  `bin/license_finder_pip.py` imports `print_` from `pip._vendor.six`, which neither the
  image's pip 26.3 nor the pip 25.0.1 a virtual environment gets still has
  (`ModuleNotFoundError`). With that line fixed, the helper still listed nothing, because it
  resolves the requirements against what is installed for the `python3` that runs it, and
  nothing was installed. The scanner-extended image now replaces the import with the builtin
  it stood for, and the build checks that the helper runs. For a Python project one
  repo-runner step installs the requirements files and, when it is installable, the project
  into an empty virtual environment (`python-env.ts`, shared with pytest and mutmut). It then
  hands `pip freeze --exclude-editable` of that environment to license_finder, with the
  environment first on PATH. A project whose dependencies are declared only in
  `pyproject.toml` or `setup.py`, and one whose Python manifests are only in a subdirectory
  (`svc/requirements.txt`), are now listed; before, both were skipped as having no package
  manifest. A failed install, or license_finder ending early
  (measured: an unreachable pypi.org ends it at the first lookup), makes the result
  incomplete and quotes pip's or license_finder's error.
- **gitleaks scans a target that is not a git checkout, and files git treats as binary.**
  Without `.git` it reported nothing; it now runs with `--no-git`. Files marked `-diff` or
  binary are read (`--text`).
- **gitleaks no longer uses the scanned repository's own `.gitleaks.toml`.** Measured on a
  fixture: the repository's file hid 11 of 11 findings. Findings matched by an allow
  comment or an allowlist are reported as dismissed findings. The fixed figure of 150
  rules evaluated is gone from the result.
- **trivy scans development dependencies** and marks them as such. Its secret allow rules,
  the files it skips and the license lists in force are in the result. `skip-dirs` and
  `skip-files` in the shipped `trivy.yaml` had no effect and are removed.
- **bandit, checkov, pmd and eslint-security find files at any depth**, and `# nosec`,
  skip comments, the priority floor and config overrides are shown in the result.
- **gosec honours `#nosec` comments and shows them.** The shipped
  `scanner-configs/gosec-config.json` carried `nosec: false` and `nosec-tag: gosec:ignore`;
  measured with gosec 2.29.0, with either key present no comment suppressed anything
  (neither `// #nosec G302 -- reviewed` nor `// gosec:ignore G302`), so an issue a
  developer had reviewed and annotated was reported open. Both keys are removed. An issue
  that a `#nosec` comment suppresses is now stored as a dismissed finding (rule
  `gosec.nosec`) whose reason quotes the comment's justification, as bandit's `# nosec`
  already was. Config keys that had no effect are removed.
- **opengrep fails when it produces no report.** Offline it used to report success with 0
  findings. Paths it skips and `nosemgrep` comments are in the result.
- **jscpd reports the right file names**; its exclusions and its cap are counted.
- **scancode's low-confidence copyleft matches are reported as dismissed findings**
  instead of being dropped. The LGPL and AGPL "or later" license keys are recognised.
  Ignore patterns that had no effect are removed.
- **pytest, mutmut and license-finder find tests, sources and manifests at any depth.**
  A project whose tests sat deeper than four directories got a false HIGH "no tests"
  finding from pytest and mutmut. Test files that pytest's own defaults skip
  (`norecursedirs`, virtual environments) are counted in the scan result.
- **A mutmut run cut at its 1200 s limit is reported as unknown**, with the limit named,
  not as "could not run the project's tests". Its source paths, `do_not_mutate`, the
  decorated functions mutmut skips and the cap of 20 survivors shown are in the result.
- **license-finder counts what it does not read**: manifests below the root (it reads
  non-Python manifests at the root only) and packages past its 500-line report cap, with
  how many of those have a flagged license. A project whose only manifests are below the
  root is a coverage gap that names them, not "no package manifest found".
- **The install caps for Python projects are counted**: 12 requirements files, 20 project
  directories.
- **dotenv-linter reports an error when it is not installed.** Its install step in
  `Dockerfile.scanner` is best-effort, and in an early 0.2.2 image (linux/arm64,
  2026-11-15) it failed, so the binary was not there. The adapter then reported a
  successful run with no findings and nine checks performed. It now fails with
  "dotenv-linter is not installed in this scanner image, so the N .env file(s) found were
  NOT linted". dotenv-linter 4.0.0 now installs on both arches (see "dotenv-linter was
  missing from arm64 images" above); PHPStan's absence is a known issue in the README.
- **`GET /scans/:id/attestation` returns the stored predicate** and its `predicateType`.
  It read a column that is always empty and returned `predicate: null` for every
  attestation.
- **The hypothesis scanner installs the project's declared dependencies** before its
  property tests run, in one step, as pytest does. Measured in the scanner image with a
  dependency the image lacks: a test importing it was a collection error ("pytest ran 0
  tests"), or, imported inside the test body, a false HIGH "Property test failure". A
  failed install is a failed result that quotes pip. pytest's error output is kept, and an
  abnormal exit (2, 3 or 4) after a summary is reported as incomplete, not clean (measured:
  a crash after 2 of 3 tests printed "2 passed" and was reported clean). A project that
  declares Hypothesis in `requirements/`, `dev-requirements.txt` or `setup.cfg` is no
  longer skipped as "no property tests". The requirements-file cap and pytest's collection
  defaults are listed in the scan result.
- **kube-linter and oxlint no longer claim checks they did not run.**
- **Every cap on the number of results kept is counted** in the scanner's result, so a
  truncated list says how many results were not kept.
- **AI triage records the severity a finding had before it changed it.**
- **The Express `helmet` rule looks for `helmet` among the runtime dependencies**, not the
  development ones.
- **A dismissed secret no longer passes its decision to a different secret.** A masked
  snippet (gitleaks `****`, trivy `***`, `REDACTED`) is never treated as "the same code"
  when a decision is carried to the next scan.
- **New code at a line where a finding was dismissed does not inherit that decision.**
  When both scans have the code of the line and it differs, the finding is open; the
  reviewed code that moved keeps its decision.
- **A dismissal an earlier version made by a framework rule or by the dataflow tracer is
  not carried to the next scan.** 0.2.2 makes neither kind (both are notes on an open
  finding), so such a finding reopens on the first 0.2.2 scan.
- **A dismissal made by AI triage is not carried to the next scan.** Until now a finding
  that triage had dismissed by majority vote (`[Auto] LLM triage: ...`) or by its
  test/fixture path rule (`[Auto] test/fixture code`) was stored already dismissed by
  every later scan, without triage looking again: also on a scan where triage does not
  run, and after the project's opt-in or the AI transport had been switched off. Now the
  finding is stored open and is decided again by each scan in which triage runs; in a scan
  where triage does not run it stays open. The same holds for a row an earlier 0.2.2 scan
  had already carried from such a dismissal. A person's decision is carried as before,
  including a dismissal made on a triaged finding without typing a reason (the stored
  reason is then still triage's; the carried reason says a user dismissed it). A
  suppression rule's is carried as before. Not covered: such a dismissal without a reason
  by a user who was later deleted reads as triage's own and is not carried.
- **A dismissal that 0.2.1 copied to every line of a file is not honoured.** 0.2.1 carried
  a decision by scanner, rule and file alone and recorded nothing on the copies. The next
  scan no longer looks those rows up; they stay stored. See "Upgrade notes".
- **n8n: `/internal/scanners/execute` returns the whole scanner result** (skip reason,
  hint, evidence, what was left out), with the non-vacuity gate and refused tool starts
  applied and its prose redacted. A scanner that throws returns a failed result, not a 500.
- **n8n: `/internal/findings/import` stores what the queue stores** for the same results:
  the per-scanner rows with the finding-intake row, in-scan duplicates dropped and counted,
  and the non-vacuity gate applied to what is posted.
- **A copy of a finding refused by the per-scan unique index is counted as a duplicate**
  instead of failing the whole scan or import.
- **`n8n-workflows/test-case-runner.json`: a skipped scanner is not a passed test case.**
- **A scanner whose tool cannot start, or prints no report, is a failed result that says
  what was not checked**, not a clean run: cargo-audit (absent from the image), bandit,
  PMD, ruff, syft, socket, newman, RESTler, locust, artillery, and cosign's strict check
  (exit 0 without its verification block is not a verified signature).
- **ffuf: 401/403 paths are stored as findings set aside by a rule**
  (`ffuf.protected-endpoints`), and results past the first 200 are counted
  (`ffuf.result-cap`).
- **schemathesis: operations past the 20 kept per failing check are counted**
  (`schemathesis.operations-per-failure-cap`).
- **kubeconform: manifests are found at any depth**; those past the first 500 are counted
  (`kubeconform.manifest-cap`).
- **llm-vuln-scan: findings dropped by the category allowlist, the 50-per-agent cap and
  deduplication are counted** in what the scan left out.
- **A scanner's partial run shows what it left out.** A run skipped as incomplete with its
  findings kept now has its "left out by default" list in the API, the reports, the
  dashboard, the PDF and the signed attestation.
- **Every left-out count says what it claims** (`countKind`: exact, at least, only part
  counted, at most), and the v3 attestation signs it. An entry with an invalid count is
  counted as malformed instead of being signed as "not counted".
- **The signed count of findings dismissed by a default rule includes those carried
  forward** from an earlier scan.
- **The attestation page no longer calls an unsigned attestation "signed".**
- **A framework note is shown where the finding is read**: on the finding's page in the
  dashboard and in the Markdown report, labelled "not a dismissal".
- **Rule defects found by the 0.2.2 closure triage** (2026-11-16, 944 findings of 17
  repositories, 641 of them product defects). Measured with gitleaks 8.30.1 on each row's
  file at the commit the finding names.
  - **gitleaks reports literal values only** (`helm-values-secret`, `jwt-secret`, the four
    connection-string rules, and the built-in `curl-auth-user`, replaced under its own id).
    `${VAR}`, `${VAR:?...}`, `${VAR:-}`, `$VAR`, `$(VAR)`, Helm `{{ ... }}`, `process.env.X`,
    `os.environ[...]`, property reads, type annotations, zod schema calls, function calls and
    identifiers are no longer secrets. A quoted literal, a bare token that ends the line, a
    compose default (`${VAR:-value}`) and a zod `.default('value')` still are, weak ones
    included. The separator no longer crosses a line break, so an empty `JWT_SECRET=` does not
    take the next line, and a curl with no login is not matched to a later one. Of the triage's
    88 readable product-defect rows 87 are no longer reported (12 before); the one left holds a
    literal default. Of its 32 literal rows 26 are reported at the same rule and line, 2 by the
    connection-string rule on the same line, 1 at the line of the `-u` instead of the `curl`,
    and 3 placeholder defaults stay set aside by the global allowlist, as before.
  - **AI triage no longer marks a gitleaks finding a duplicate of one from another commit** or
    with another fingerprint (bulletproof-memory: three literal defaults had been closed as
    duplicates of variable-only lines). A history finding's description names the commit whose
    version of the file its line number refers to.
  - **scancode `LICENSE-SNIPPET-001` reads source code only, and reads `OR`** (operator ruling
    2026-11-29). A match in a document, SBOM, JSON, YAML or a file with no extension is stored as
    a dismissed finding (`scancode.not-source-code`) and counted. A licence expression is
    evaluated: `A OR B` takes the less restrictive side, `AND` the more restrictive, `WITH` the
    licence. GPL text in a `.c`, `.py` or `.ts` file is still reported. 53 of the triage's 68
    findings are in such files; the other 15 name licences in this product's own TypeScript and
    are still reported.
  - **opengrep: a `javascript.*` or `typescript.*` rule's finding in a file that is not
    JavaScript, TypeScript or a template embedding it is set aside** (`opengrep.language-scope`)
    and counted. Of the registry rules the scanner runs, only `detect-insecure-websocket` was
    unscoped (`languages: [regex]`, no `paths`).
  - **opengrep: `python.lang.compatibility.*` findings are stored at `info`**, not high; the
    tool's severity is kept in `metadata.originalSeverity`.

### Security
- **`docker-compose.extended.yml` no longer publishes the DefectDojo database password.** Its
  bundled `defectdojo-db` and the DefectDojo URL take `DD_DB_PASSWORD`, required from `.env`
  (`.env.example`, SECURITY.md §13.2).
- **A local attestation signature is verified with this server's key**, not with the key
  stored beside it: a forged or re-signed attestation, or one signed by a replaced key, is
  reported as not valid. In Docker Compose the scan worker and the API now share the
  `signing_keys` volume, so what the worker signs verifies. Before, the worker signed with
  a key of its own that changed whenever its container was recreated; attestations signed
  that way are reported as "Signed by a key this server does not hold".
- **`POST /attestations/:id/resign` no longer signs whatever predicate is stored.** It
  signed the stored row as it was, so an unsigned attestation that had been changed in the
  database, or whose scan results had changed since, got this server's signature and then
  verified. It now builds the attestation again from the scan's stored data, as
  `POST /attestations` does, and signs and stores that one under the same id. When the
  stored predicate says something else in any section, nothing is signed or written and the
  call returns 409 naming the sections that differ. The same holds when `POST /attestations`
  finds an unsigned attestation for the scan. An unsigned attestation made by an earlier
  version (predicate v1 or v2) is refused the same way; a new scan gets a signed one. After
  a successful re-sign the attestation's date is the time it was signed.
- **Text from the scanned repository cannot add fields to the SARIF suppression
  justification or the GitLab SAST facts**, and a file name or a low/info title cannot
  inject Markdown into the report.
- **Markdown report: text from a scanner is escaped for every finding**, not only for
  findings of the AI stages. A scanner's description quotes the scanned repository (lychee
  puts a URL from its files there), so a repository could place a link with misleading
  text, an image fetched when the report is rendered, raw HTML, a table-breaking `|` or a
  forged heading in the report. Escaped now: description, fix, action, scanner, CWE and
  OWASP of an open finding; scanner, rule, CWE, OWASP and the dismissing user's name of a
  dismissed finding; a suppression rule's match value and reason; the scanner column of the
  "Scanners Executed", "Coverage Gaps" and "Not Applicable" tables; the project name, branch,
  commit and profile in the header. Rule ids and the commit are code spans a backtick cannot
  close, and a title stays on its heading line. The escaper also covers a line of `===` or
  `~~~`, `+` and `1.` at the start of a line (a heading, a code block to the end of the
  report, list items). Visible change: Markdown a scanner writes in a description on purpose
  (backticks, a link, a list) is now shown as text.
- **trivy: the stored report no longer carries the file lines a misconfiguration points
  at.** They held unmasked values such as a token on a Dockerfile `ENV` line, and the
  stored report is returned by the n8n route and uploaded to DefectDojo.
- **Every tool start runs git with `safe.bareRepository=explicit`** and caps the total
  size of the target-specific git settings at 256 KiB (a larger set made every later tool
  start fail), keeping the previous set in force when one is refused.
- **A scanned repository's own code no longer runs in the scanner.** With
  `CODEHARDENER_RUN_REPO_CODE=1`, the steps that execute repository code (installs, test
  suites, builds) start only in the `repo-runner` container, started with the `repo-code`
  Compose profile; its one way out is the `repo-egress` allow-list proxy. Without the
  runner those scanners skip (`repo_code_isolation_unavailable`); they never run in the
  scanner instead. Design and limits: `docs/security/repo-code-isolation.md`.

  Measured on 2026-11-15, Docker Desktop for macOS: one scan of the same repository on a
  throwaway 0.2.1 stack and on a throwaway 0.2.2 stack, both holding made-up marker
  values as secrets. The repository's Jest suite made each attempt below and reported the
  outcome. This is a measurement of these attempts, not a proof that no other path exists.

  | Attempt by repository code | 0.2.1 | 0.2.2 |
  |---|---|---|
  | Runs as | uid 1001 (the scanner's user), in `scanner` | uid 20000, in `repo-runner` |
  | Secrets in other processes' environments (`/proc`) | `DB_PASSWORD`, `JWT_SECRET`, `INTERNAL_API_KEY` read | none read; 0 of 3 other processes readable |
  | AI bridge token file | read | not present |
  | The runner's channel key | (no runner) | permission denied |
  | Attestation signing key (`/app/keys`) | read | permission denied |
  | A file of the operator's outside the repository (`/host-code`) | read | not present |
  | Scanner configuration (`/configs`) | listed | empty |
  | `postgres:5432`, `redis:6379`, `backend:4000` | all connected (Redis answered, backend returned 200) | none of the names resolve |
  | Direct connection to the internet, by address and by name | connected | network unreachable; names do not resolve |
  | A port published on the host | connected | not reachable |
  | Through the proxy: `registry.npmjs.org:443` | (no proxy) | allowed |
  | Through the proxy: another site, the registry on port 80, `postgres`, `backend`, the metadata address, a look-alike host name, a plain `GET` | (no proxy) | each refused with 403 and logged |
  | Write into the scan target | the scanner's own copy changed | only the runner's copy changed; the scanner's was unchanged |
  | Write into `/scan-results` | written | read-only file system |
  | Files it left, after the scan | still in the scanner's `/scan-target`, `/scan-results` and `/tmp` | none, in `scanner` or `repo-runner` |
  | A process it left running, after the scan | none | none |

  An independent review of this change before release found nine things; what it changed:
  - **Which temporary paths cross between scanner and runner is no longer worked out from a
    step's text.** A step's arguments can carry a repository file name or the output of an
    earlier step, so a repository could name any of the scanner's `/tmp` paths to be sent
    to the runner or written from it. Each adapter now registers the paths it creates
    (`repo-code-scratch.ts`); a step that names any other is refused.
  - **The end of a session is checked, not assumed.** The agent kills the session's
    processes itself as well (a step that filled the process limit could stop the old
    sweep from starting), empties `/dev/shm` and `/dev/mqueue` along with the two tmpfs
    mounts, and exits, so that the container is replaced, if a process, a file or a
    System V object of that session's user is still there. A connection to the agent from
    inside the runner is closed at once.
  - **A tunnel to a built-in package index must be TLS for that index.** The proxy reads
    the server name in the handshake and forwards nothing unless it is the allowed host;
    the indexes share content networks on which the server name chooses the site.
  - The runner's Compose settings are pinned by a test, value by value
    (`compose-isolation.test.ts`).
  - The scanner worker refuses to start with the test runner's variables (`VITEST=true`
    and `NODE_ENV=test`), which would run repository code in the scanner.
  - Known and unchanged: a step larger than 128 KiB fails as a tool error.
- **A scan target's own git configuration can no longer run a program through the git a
  tool starts itself, also under a name the repository chose.** This concerns a target the
  product did not clone (the existing `/scan-target` contents, with no repository URL),
  which carries the `.git/config` its author wrote. The fixed settings forced on every
  start could not name a content filter, a diff driver or a configured hook that the
  repository named itself. Measured with git 2.52.1 (the scanner image) and 2.54.0, git
  run as a tool runs it, on checkouts whose "program" only creates a marker file:

  | Setting in the target's `.git/config` | A tool's own call | Before | Now |
  |---|---|---|---|
  | `filter.<name>.clean`, `.process` | `git status`, `git diff` | the program ran | does not run; same output |
  | `diff.<driver>.textconv` | `git diff` | the program ran | does not run; the same diff |
  | `diff.<driver>.command`, `diff.external` | `git diff` | the program ran | does not run; git stops with an error |
  | `hook.<name>.command` with `hook.<name>.event` (git 2.54.0 only) | `git status` | the program ran | does not run |

  Before a scan starts, these names are read from the target and from every checkout
  nested in it (`git config --get-regexp`, which runs nothing), and each gets a fixed
  value in the environment of every tool. No product call reached the first three rows
  (gitleaks and scorecard were closed where their calls are built); the last row was not
  reachable in the shipped image, whose git has no configured hooks, and would have opened
  with a git upgrade. A target whose git configuration cannot be read, or that holds more
  than 200 checkouts, is not scanned. Not covered: a bare repository stored inside the
  target under a name other than `.git` (README, "git").

  An independent review of this change before release reproduced a tool's `git status`
  still running a submodule's clean filter in two layouts the reading missed, and found
  five smaller things; what it changed:
  - a submodule whose `.git` is a symlink is read (git follows it);
  - a directory that can be entered but not listed stops the scan, because a submodule
    under it is reached by git through the index and could not be read;
  - a checkout owned by another user than the scanner's stops the scan (git hid its
    configuration from the scanner, which read as "no such key");
  - the values name `/bin/cat` and `/bin/false`, not programs looked up on a `PATH` a tool
    may have changed;
  - a key longer than 4096 bytes is refused before any tool starts;
  - `pager.<command>` is set to "do not page";
  - `/internal/scanners/execute`, which runs one scanner outside the pipeline, makes the
    same call first.

  Known effect: with a content filter switched off, a git-lfs checkout whose files were
  copied in shows its large files as modified to a tool that asks `git status`.
- **trivy's secret findings are reported.** The adapter asked trivy for secrets and listed
  "Secret detection" in its evidence, but the parser had no branch for them, so every
  secret trivy found was dropped. Each is now a finding showing only the line trivy itself
  masked, and the stored report no longer carries the unmasked lines around a match
  (`trivy.secrets.test.ts`).
- **gitleaks runs its built-in rules again with the shipped configuration.**
  `scanner-configs/gitleaks.toml` said it extends the built-in rules but lacked
  `useDefault = true`, so gitleaks ran only the 49 rules in that file. Measured with
  gitleaks 8.30.1 in the scanner image on generated fake tokens: a PyPI upload token and a
  Shopify access token, both found by built-in rules, were not reported; with the line
  added they are (`gitleaks.shipped-config.test.ts`).
- **gitleaks' result says how much history it read.** It always said "Full git history
  scanned (every commit of every ref)". A repository URL is cloned with `--depth 1`, so
  on those scans gitleaks read one commit. The result now gives the number of commits
  gitleaks scanned and, for a shallow clone, says that earlier commits were not read.
- **The `deep` and `full` profiles clone the whole history of the scanned branch.** On
  those profiles the clone is `git clone --single-branch` instead of `--depth 1`, so
  gitleaks reads every commit of the branch and finds a secret that an earlier commit
  added and a later one removed. Measured with git 2.54.0 on a two-commit fixture: one
  commit and a `.git/shallow` file before, two commits and no `.git/shallow` after
  (`scan-target-git.test.ts`). The clone of a large repository takes longer and is given
  15 minutes instead of 5. The `quick`, `standard` and `comprehensive` profiles keep the
  one-commit clone, and their gitleaks result still lists the earlier commits as not read
  (`gitleaks.shallow-history`). On every profile only the scanned branch is fetched: a
  secret that exists only on another branch is not read.
- **scancode-toolkit and mutmut are installed from hash-pinned locks**
  (`backend/scanner-requirements/scancode-venv.txt` and `mutmut.txt`, with `--require-hashes`),
  like the other Python tools in the image. Before, both resolved their closures at build time
  from artefacts nothing verified. The locks resolve to the same pins on arm64 and amd64.
  Every pinned release was uploaded at least 14 days before the lock (2026-11-15). The caps
  this needed are named in each `.in`: for scancode, importlib-metadata 10.1.0; for mutmut, click 8.5.0,
  markdown-it-py 4.2.0, mdit-py-plugins 0.6.1 and platformdirs 4.14.2. The scancode lock
  keeps `click~=8.1.0`, `pluggy>=1.6,<1.7` and setuptools below 81. Its two source builds
  (scancode-toolkit 32.0.2, pyicu) use the venv's own hash-checked setuptools and wheel
  (`--no-build-isolation`). The mutmut lock is constrained by `pytest.txt`. Images built from
  the locks on both architectures passed `pip check`, found the MIT license in a fixture
  with scancode, and ran mutmut on a fixture. One exception to the 14-day rule, granted by
  the owner: soupsieve is pinned to 4.0 (uploaded 2026-11-03), because 3.0.4, the newest
  release old enough, carries GHSA-mmhr-3c5m-f64f (high), fixed in 4.0. That pin was changed
  after the proof images were built; its hashes were checked against PyPI with
  `pip download --require-hashes`.
- **lychee no longer checks `file://` links against the scanner's own filesystem.** A link
  such as `file:///etc/passwd`, or a relative link that climbs out of the repository, was
  resolved inside the scanner container. Measured with lychee 0.23.0 in the scanner image:
  it answered "200 OK" for a path that exists and "Cannot find file" for one that does
  not, so a repository could ask which paths exist in the scanner. Such links are now
  excluded and counted in the scan result (`lychee.file-links-outside-target`); links to
  regular files of the repository are still checked. A symlink of the repository was
  followed the same way (`docs/link.md` -> `/etc/passwd` answered "200 OK"), so a link to
  a symlink, or to a path under one, is no longer checked either and is counted under
  `lychee.file-links-through-symlinks`. A file link whose path has a percent-escape or a
  doubled slash is not checked either (`lychee.file-links-escaped`): lychee decodes the
  escapes after matching its exclusions, and `file:///scan-target/..%2fetc%2fpasswd`
  answered "200 OK" with the other two rules in force (found by the independent review,
  reproduced). This also leaves out links to the repository's own files whose names need
  an escape, such as a space. A repository with more than 2,000 symlinks, or
  with a directory that cannot be listed, gets no file link checked at all, and the
  result says so.
- **A framework's defaults no longer dismiss findings.** In a project detected as Django,
  Rails, Spring, FastAPI, gin, echo or Express, findings for SQL injection, CSRF or XSS
  were set to false positive with a reason such as "Django ORM uses parameterized queries
  by default". Measured with bandit in the scanner image on a Django project: its raw-SQL
  rule (B608) and `mark_safe()` rule (B308) were dismissed this way, although they flag
  exactly the code the reason says the framework does not protect. Such a finding now
  stays open and carries the framework's default as a note (`metadata.frameworkNote`).
  Open-finding counts go up on projects that use these frameworks.
- **A "sanitized" dataflow match no longer dismisses a finding.** Until now a finding within
  5 lines of a sink the dataflow tracer judged sanitized, in a file whose path ended like the
  sink's, was stored as a false positive without anyone looking. Measured on a fixture through
  the real tracer: a comment `// TODO: escape this` between source and sink was enough for a
  string-concatenated query to count as sanitized, and its SQL-injection finding was dismissed,
  as was a finding of any other rule nearby. Such findings now stay open; what the tracer saw
  stays on the finding (`metadata.enrichment`). Expect more open findings on projects where
  this rule had been dismissing them. Rows dismissed by earlier versions keep their reason.
- **Node 22.23.5 in every image, Next 16.4.6 in the dashboard.** backend, dashboard,
  scanner, scanner-extended and llm-runner move from node 22.23.4 to 22.23.5 (pinned by
  digest; alpine 3.23.8, llm-runner bookworm-slim). Node's release index marks 22.23.5
  (2026-11-11) a security release; its November 2026 post lists 16 CVEs, 7 of them HIGH,
  across 22.x, 24.x and 26.x (HTTP/2, HTTPS, TLS). It is 9 days old at the build, so this
  is a recorded **exception to the 14-day cooldown**. Next 16.4.6 (sharp 0.35.5) carries
  the fix for GHSA-2464-fhr4-w9xw (critical, unauthenticated RCE in the Image Optimization
  API with SVG files; fixed in 16.4.1). image-risk with the trivy DB of 2026-11-19T19:04Z
  on the merged images: backend, dashboard and scanner pass (exit 0, 0 blocking, 0
  accepted); scanner-extended has its 16 disclosed rows (`docs/SECURITY-ACCEPTED-RISK.md`).
  `npm audit --omit=dev` on the dashboard: 0 high, 0 critical, 2 moderate (minimatch).
- **llm-runner no longer ships npm.** Its first image-risk run (2026-11-20) failed on 10
  HIGH, all in the npm 10.9.9 the node image bundles (`/usr/local/lib/node_modules/npm`:
  brace-expansion 2.0.2 ×5, ip-address 10.1.0, pacote 19.0.2 and 20.0.1, picomatch 4.0.3,
  sigstore 3.1.0), the same on node 22.23.4. Nothing in the image runs npm (the bridge
  spawns only `claude`, and the root filesystem is read-only), so npm and npx are removed
  after the CLI is installed and checksum-verified, and the build fails if either remains.
  image-risk now passes (exit 0, 0 blocking; 38 Debian 12.15 OS findings with no fix are
  listed in `docs/SECURITY-ACCEPTED-RISK.md`, which now covers this image). Run as compose
  runs it, the bridge starts on CLI 2.1.325 and its health check passes.
- **A scanner's error text no longer carries the DAST login password or a credential in
  the target URL.** When a tool failed with no output of its own, or was killed by a signal
  it was not sent by the scan (the OOM killer, a container stop), the stored error quoted
  Node's "Command failed: <command line>", and ZAP passes the login password on its command
  line as `-config formhandler.fields.field(1).value="…"`. Redaction could not remove it: an
  ordinary password has no shape a pattern recognises. That command line is now dropped
  whole, in the stored scan, in the answer of `POST /internal/scanners/execute` (which n8n
  keeps), and when a scanner builds the error itself (sqlmap). A process killed by an
  outside signal is reported as killed, naming the signal, not as "could not be executed".
  Error text longer than 64 KiB is replaced by a note giving its size instead of being cut
  before redaction, which could leave the start of a private key behind; a cut error,
  `skipHint` or evidence text now ends in `…`. User and password in a URL
  (`https://user:pass@host`) are removed from the findings of pa11y, axe, Playwright, ZAP
  and nuclei and from the `targetUrl` and `loginUrl` log fields. The raw tool output kept
  with a result (`rawOutput`) is not changed by this.
- **The raw tool output kept with a result, and the error text scanners build themselves,
  no longer carry the DAST login password or a credential in a URL.** `rawOutput` is
  scrubbed when a scanner's result enters the pipeline, for scans run by the worker and by
  n8n (`POST /internal/scanners/execute`), so the answer n8n stores and the report uploaded
  to DefectDojo no longer quote a dropped command line or `https://user:pass@host`. A JSON
  report stays valid JSON: its string values are scrubbed and it is rewritten only when one
  changed, so DefectDojo's own parsers still read it and a clean report is kept byte for
  byte. A string value or a block of text over 64 KiB is replaced by a note giving its
  size. Error and `skipHint` text that quotes a tool's output, a URL or an exception is now
  scrubbed where the scanner builds it: the pages pa11y could not read, Playwright's
  browser-launch and runner text, the catch block of every scanner, the error of a scanner
  that throws (it was redacted but kept the command line), and the tool output quoted by
  some 50 scanners and their shared helpers.

### Known issues
- **React Server Components CVE-2026-126187 (GHSA-xqc2-xf4c-x3h3, critical,
  unauthenticated remote code execution) is not fixed in the dashboard.** Next 16.4.6, the
  newest stable release, bundles React `19.3.0-canary-278794d7-20261002`, built before the
  fix (React 19.3.1, published 2026-11-10). The dashboard uses the App Router. image-risk
  and `npm audit` do not report it, because the vulnerable code is vendored inside `next`.
  It clears with a stable Next release that bundles the fixed React. 0.2.2 ships without
  that fix and does not publish a dashboard image; compose builds the dashboard locally
  (owner ruling 2026-11-30). Until then, keep the dashboard on a loopback or
  otherwise trusted network: the default compose file binds it to `${BIND_ADDR:-127.0.0.1}`.

### Upgrade notes
- **Expect different numbers on the first 0.2.2 scan.** gitleaks runs its built-in rules,
  reads targets without `.git` and ignores the repository's own `.gitleaks.toml`; trivy
  reports secrets and development dependencies; scanners find files at any depth. Open
  findings can go up. Findings that a default rule sets aside now appear as dismissed
  findings, so the dismissed count goes up as well; they do not lower the score.
- **`deep` and `full` scans clone the whole history of the branch**, which takes longer
  on a large repository.
- **Attestations made before 0.2.2 by the scan worker show as not valid**, because each
  was signed with a key that no longer exists. Re-run the scan to get one signed with the
  server's key. Helm installs: see "Known issues" in the README.
- **Some dismissed findings reopen on the first 0.2.2 scan.** They are the ones 0.2.1
  dismissed only because another line of the same file had been dismissed for the same
  rule, the ones 0.2.1 dismissed by a framework rule or by dataflow analysis, the ones AI
  triage dismissed (they are decided again by a scan in which triage runs), and the ones
  where the code at a dismissed line has changed. A dismissed secret
  that moved to another line also reopens (its snippet is masked, so it cannot be matched
  by its code). To count the rows 0.2.1 copied:
  `SELECT COUNT(*) FROM findings WHERE status IN ('ignored','false_positive','fixed','deferred') AND dismissed_reason IS NULL AND dismissed_at IS NULL AND metadata->'carriedForward' IS NULL;`
- **Migration 031** (a project's test-run settings) is applied on start by Docker Compose
  (`scripts/init-all.sh`). A Helm install whose database an earlier release created applies
  `postgres/migrations/031_project_test_run_settings.sql` itself; without it, every
  `PATCH /projects/:id` and every scan start fails, because both read the new columns.
- If you set `CODEHARDENER_RUN_REPO_CODE=1`: start the runner as well
  (`docker compose --profile repo-code up -d --build`), or those scanners skip. It is not
  available with `docker-compose.prod.yml` or the Helm chart in 0.2.2.
- If you layer `docker-compose.extended.yml`: set `DD_DB_PASSWORD` in `.env`, or Compose does
  not start (it interpolates every service, profile or not). An existing `defectdojo_db` volume
  keeps the password it was created with: set the variable to that, or remove the volume.
- If you ran the host bridge: it is no longer reached by default. Either move to
  `llm-runner` (guide above) or set `CLAUDE_BRIDGE_URL` yourself.
- Set `LLM_TRANSPORT` (`api-key` or `runner`). A key or runner URL alone no longer turns
  the AI stages on.
- **Helm / Kubernetes installs have no AI stages in 0.2.2.** The AI transports ship on
  Docker Compose only (`docker-compose.yml`); the Helm chart and
  `docker-compose.prod.yml` carry no AI transport settings and no `llm-runner`.
- Not verified in this release: a signed-in run through `llm-runner`. See "What was
  measured, and what was not" in the guide.

## 0.2.1 — 2026-11-13 fixes for the 0.2.0 known issues

The five items the 0.2.0 README listed under "Known issues in this release", and two more
found while verifying them end to end (trivy and scan retry, below). Bug fixes, one new
API key permission (`dashboard:read`), and one changed default: `scanner.keda.enabled: false`
in the Helm chart.

### Added
- **API key permission `dashboard:read`.** It grants one route, `GET /api/v1/dashboard/summary`,
  so a read-only key can feed an external status panel. The other dashboard routes
  (`/trend`, `/scanners`, `/activity`) stay refused to API keys, and no existing permission
  gains access (`api-key-permissions.ts`, `auth.api-key-scope.test.ts`; the dashboard's
  key form lists it).

### Fixed
- **Scans with enriched findings failed on the shipped schema.** `chk_findings_dataflow`
  allowed `direct | indirect | sanitized | none`, while `finding-enrichment.ts` writes
  `confirmed | sanitized | no_match`; the findings INSERT was refused and the scan ended
  `failed` with nothing stored. Migration `030_scan_status_and_dataflow_values.sql` (plus
  `postgres/init.sql` for fresh installs) replaces the constraint. The three legacy values
  stay allowed so a database that holds such rows still validates.
- **`queued` was not an allowed scan status.** The same migration adds it to
  `chk_scans_status`. The controller's update to `queued` (`scans.controller.ts`, trigger
  and retry) now applies only to a scan that is still `pending`: the job is already on the
  queue when it runs, and an unconditional update could move a scan the worker had started
  back to `queued`. The dashboard shows, filters and polls `queued` scans
  (`scans/page.tsx`, `scans/[id]/page.tsx`, `useScan`).
- **A retried job could end `completed` with the earlier attempt's error.** The worker now
  clears `error_message` and `completed_at` when it sets a scan `running`, and clears
  `error_message` when it sets it `completed` (`scan.queue.ts`).
- **gitleaks reported nothing in the worker, on every scan.** The 0.2.0 README said it
  "can return an empty result"; measured, it always did. `gitleaks.ts` sent
  `--report-path /dev/stdout`; a tool spawned from node gets a socket for stdout, opening
  `/dev/stdout` on a socket fails (ENXIO), and gitleaks 8.30.1 stopped with "Report path is
  not writable" before scanning (exit 1, no output) on a clean repository and on one with a
  planted token alike. The non-vacuity gate reported that as a `vacuous_success` gap, so it
  was never shown as clean, but no secret was ever detected by the worker. The adapter now
  sends `--report-path -`, and a run that writes no report is a failed scanner carrying
  gitleaks' own last stderr line (`gitleaks.report-path.test.ts`).
- **The default scanner image failed image-risk.** `golang.org/x/net` floor raised from
  v0.60.0 to v0.62.0 in `backend/scanner-go-tools/floors.txt` (CVE-2026-78661; v0.62.0 was
  published 2026-10-27 and left the 14-day cooldown on 2026-11-10). Measured 2026-11-13 on
  an image built from this tree, trivy 0.69.1 with the DB of 2026-11-13T07:00Z: image-risk
  exits 0, 0 blocking, 0 accepted. The opt-in scanner-extended image, rebuilt the same day,
  still fails by design, with 16 rows instead of 38: its 14 x/net rows are gone, and the
  overrides node-forge `^1.4.1` (`backend/scanner-newman`) and body-parser `^2.4.0` /
  `1.20.9` (`backend/scanner-extended-tools`), past the cooldown since 2026-11-10, clear 10
  more. None of the 16 has a compatible fixed release (`docs/SECURITY-ACCEPTED-RISK.md`).
- **trivy reported nothing on every docker compose scan** (not on the 0.2.0 list; found by
  the end-to-end run of these fixes). `scanner-configs/trivy.yaml`, which docker-compose
  mounts at `/configs` and the adapter passes with `--config`, set `cache.dir:
  /tmp/trivy-cache`. The worker runs trivy with `--skip-db-update` against the database
  baked into the image, reached through a per-run HOME; the config's cache directory took
  trivy away from it, and trivy stopped with "--skip-db-update cannot be specified on the
  first run" (exit 1, no output). The scan recorded trivy as an errored scanner with
  "Unexpected end of JSON input", so it was never shown as clean, but no vulnerable
  dependency was reported. The `dir` line is removed, and a trivy run that writes no report
  now fails with trivy's own FATAL line (`trivy.no-report.test.ts`). Measured in the scanner
  image with the worker's argv: shipped config, exit 1 and 0 bytes; config without the line,
  exit 0 and 32 vulnerabilities on the test repository. The Helm chart does not mount this
  file and was not affected.
- **Retrying a scan that had no recorded commit always failed** (not on the 0.2.0 list;
  found by the same run). `retryScan` put the original row's `commit_sha` on the job; for a
  scan that failed before its checkout, that is NULL, and the worker rejected `null` with
  `[invalid_commit] Invalid commit sha: null`. The usual scan to retry is exactly that one
  (a clone that failed). The job now carries no commit when none was recorded
  (`scans.controller.retry.test.ts`). Measured through the API: a `clone_failed` scan,
  retried after its repository URL was corrected, ends `completed` with no error.
- **A retried scan always ran the `standard` profile.** `retryScan` queued `standard`
  whatever the original scan used and stored no profile on the new row, so a retried
  `quick` scan ran the standard fleet and a retried `full` or `deep` scan lost most of its
  scanners. A retry now runs and records the original profile
  (`scans.controller.retry.test.ts`).
- **The end-of-run sweep lost to a pid hopper when many processes were visible** (not on
  the 0.2.0 list; found by the first CI run of this branch). The sweep listed `/proc` and
  read every process's environment; with a few hundred processes the list is stale before
  it is read, so a process that keeps forking a successor was never seen alive. Measured
  in one container, `argv-exec-hopper.test.ts`: with its own pid namespace (5 processes) no
  hopper survived; with the host's (about 400) 1 of 5 and 5 of 5 did, and on the CI runner
  5 of 5 and 3 of 5. A pass that was not quiet is now followed by `chaseTagged`
  (`argv-exec.ts`), which reads the last pid handed out from `/proc/loadavg` and the few
  pids around it, and signals a tagged one at once. With it: 0 survivors in 9 of 9 runs of
  the test (6 with about 400 processes visible, 3 with 5). Where `/proc/loadavg` does not
  report a last pid, the sweep works as before.
  An independent check then found the first version of the chase looping for ever when
  the last pid read was 2^53 or more (only a fake or broken `/proc` can report that): the
  loop now takes a fixed number of steps and a last pid above 4194304 (the kernel's limit)
  is not believed (`argv-exec-chase.test.ts`, 22 tests on a fake `/proc`, which also pin
  that only a process carrying the run's tag is signalled, never pid 0, pid 1 or the
  worker).
- **`npm run test:acceptance` failed in every copy of the repository without
  `reports/llm-scan-ab/`** (found by CI once the unit step passed). Ten tests in
  `must-find.test.ts` read the recorded arms `fixed.json` and `shipped.json`, which are
  findings about another repository and are not part of this one. With
  `ACCEPTANCE_FIXTURE_OPTIONAL=1` (set in CI) they now skip with a banner when that
  directory is absent, as the fixture-replay tests already did; without the flag, or with
  the directory present and a file missing, they fail as before. The fixture-replay block
  of `sharded-path.test.ts`, which replays `fixed.json`, skips on the same terms. Those
  assertions are not verified in CI.
- **Helm chart** (`helm/codehardener`; rendered, schema-validated and, for the first time,
  installed on a cluster: single-node k3s v1.36.5, 2026-11-13; what was and was not tested
  is in README "Known issues in this release"):
  - the scanner runs as uid/gid 1001, the image's `scanner` user (was 1000);
  - `readOnlyRootFilesystem`, `allowPrivilegeEscalation` and `capabilities` were rendered
    into the POD security context, where they are not valid fields (kubeconform `-strict`
    rejected the Deployment). They are now the container's; the pod's are
    `scanner.podSecurityContext`;
  - every path the worker writes is a volume: `/scan-target`, `/scan-results`, `/tmp`,
    `/var/tmp` (the old mounts, `/tmp/scans` and `/opt/scanners`, are paths the worker
    never uses);
  - an init container (root, `CAP_CHOWN` only, read-only root) gives `/scan-target` and
    `/scan-results` to the scanner user. An `emptyDir` starts owned by root, and git
    refuses a work tree its user does not own;
  - the KEDA trigger's list is `bull:scans:wait` (was `bull:scan-queue:wait`), and
    **`scanner.keda.enabled` now defaults to `false`**: every scan job is added with a
    BullMQ priority, BullMQ keeps prioritized jobs in the sorted set
    `bull:scans:prioritized`, and KEDA's `redis` trigger reads list lengths only. With
    the old default (`minReplicaCount: 0`) the scanner would never have been started.
  - found by the cluster run: backend and scanner exited at start, because the chart set
    no internal API key (and no JWT secret for the scanner) and the application refuses the
    published placeholder values in production. `codehardener-secrets` now also holds
    `internal-api-key`, both deployments read both values from it, and the two generated
    values are kept across `helm upgrade` (they were regenerated on every upgrade, which
    would have signed every user out);
  - found by the cluster run: the scanner's NetworkPolicy allowed no DNS, so the worker could
    not resolve the PostgreSQL and Redis Service names and exited with "Database connection
    required for worker". The policy now allows port 53 to kube-dns. Measured from a pod with
    the scanner's labels: lookup fails (`EAI_AGAIN`) without the rule, and with it the lookup
    and the connections to 5432 and 6379 succeed.
  - found by the cluster run: the bundled PostgreSQL and Redis could not start. The pinned
    Bitnami subcharts (postgresql 15.5.38, redis 18.19.4) name images Docker Hub no longer
    has (`NotFound`, pods in `ImagePullBackOff`). **The subcharts are removed.** The chart
    now carries its own single-instance PostgreSQL and Redis StatefulSets on the official
    `postgres:16-alpine` and `redis:7-alpine` images (the ones docker-compose uses), each
    non-root with a read-only root filesystem, its own generated Secret (kept across
    upgrades) and a NetworkPolicy that admits only this release's pods.
    **Values changed:** `postgresql.primary.*` and `redis.master.*` are now
    `postgresql.resources` / `postgresql.persistence` and `redis.resources` /
    `redis.persistence`; `postgresql.metrics` (the exporter) and `redis.architecture` are
    gone; the Service names are `<release>-codehardener-postgresql` and
    `<release>-codehardener-redis`. A release installed from the 0.2.0 chart cannot be
    upgraded in place (it never ran; its datastores could not start);
  - found by the cluster run: nothing created the database schema, so every API call that
    touched the database failed on a fresh install (`POST /api/v1/auth/register`: 500). A
    Job (`schema.enabled`, on by default) now runs after each install and upgrade and
    applies `helm/codehardener/files/init.sql`, a copy of `postgres/init.sql`
    (`helm-schema-copy.test.ts` fails when they differ), in one transaction, only when the
    database has no tables. It works for the bundled and an external database and never
    alters an existing schema.
  - found by the cluster run: the dashboard pod could not reach the backend. Its `/api`
    proxy target is fixed at image build (`http://backend:4000`), no Service had that name,
    its NetworkPolicy allowed no DNS, and the backend's policy did not admit the dashboard.
    The chart adds a `backend` alias Service (`dashboard.backendAlias`, on by default), DNS
    egress for the dashboard and dashboard ingress on the backend. Measured on k3s from
    inside the dashboard pod: `/api/v1/billing/plans` through the proxy returned 500 before
    and 200 with JSON after.

## 0.2.0 — 2026-10-29 dogfood port

Re-snapshot of the maintainer's current working tree onto the public repository
(the 0.1.0 public release was a July 2026 snapshot). 357 upstream commits are folded
into this release.

### Added
- **Optional Claude Code CLI bridge** (`scripts/claude-bridge.mjs`,
  `scripts/install-claude-bridge-launchd.sh`, `backend/src/services/scanners/claude-bridge-client.ts`).
  LLM assurance stages and LLM verification can run through `claude -p` under the
  operator's own Claude Code CLI login. Off by default: projects must opt in
  (`llm_analysis_enabled`), and the bridge must be started on the host. No Anthropic
  API key is used; `ANTHROPIC_API_KEY` is pinned to `""` in `docker-compose.yml`.
- **LLM consent gate** (`backend/src/services/consent/`, `dashboard/src/lib/consent-disclosures.ts`):
  three-state opt-in with the four disclosures stated in `SECURITY.md` §8.4.
- **Coverage-aware scoring and verdicts**: scans record per-analyzer coverage
  (`scan_coverage`), a non-vacuity gate refuses to report a scanner that read nothing as
  clean, skipped analyzers render as skipped in the dashboard and CLI
  (`cli/src/verdict.ts`, `dashboard/src/components/ProjectScoreVerdict.tsx`), and the
  quality score is capped when coverage is missing.
- **Cross-scanner de-duplication** with carry-forward of dispositions between scans.
- **Secret redaction** of scan-target content before it reaches any LLM prompt, plus
  configurable scan exclusions.
- Acceptance suite (`backend/tests/acceptance/`, `npm run test:acceptance`) with a
  vendored, digest-pinned fixture; dashboard and CLI unit test runners
  (`vitest run` in each).
- Hash-locked scanner Python tool requirements (`backend/scanner-requirements/`) and a
  scanner image CI workflow (`.github/workflows/scanner-image.yml`, builds only).
- Signed residual-risk records (`docs/security/residual-risks/`) and the scanner
  requirements document (`docs/BRD-scanner-blindness.md`) that the test suite cites.
- `PATCH /api/v1/auth/me`.

### Fixed
- Repository URL and GitHub clone tokens are kept out of `git` argv and `.git/config`.
- The dashboard login page signs users in.
- ZAP, Nuclei, Pa11y and axe-core run without a shell; a contradictory exit status is a
  failure, and an unreachable DAST target is reported as skipped rather than clean.
- Dependency security updates across backend, dashboard and CLI (Next.js 16.3.8,
  simple-git 4, nanoid 3.3.18, vitest 3.2.7 in the CLI, and others).

### Security (release hardening, 2026-10-29)
- Runtime dependencies upgraded so `npm audit --omit=dev` reports 0 vulnerabilities in
  backend, dashboard, CLI and Node SDK (backend re-checked 2026-10-29: a later advisory,
  GHSA-rmxm-3fg6-px4f, moderate, `@hono/node-server` 1.19.10-2.1.2 via
  @modelcontextprotocol/sdk, `serveStatic` double-decodes the path, is fixed by raising
  the existing override to `@hono/node-server` 2.1.5, published 2026-10-13, 16 days before
  the build): Next.js 16.4.3 (fixes two CRITICAL RCE
  advisories in 16.3.x), sharp 0.35.5, @modelcontextprotocol/sdk 1.32, multer 2.5,
  compression 1.8.2, body-parser 2.4 / 1.20.9, js-yaml 3.15.2 / 5.5, brace-expansion
  5.0.12, and **zod 4** (backend and dashboard).
- Images: backend and dashboard run `apk upgrade` at build time and no longer ship the
  npm CLI bundled in the Node base image (its own dependency tree carried HIGH/CRITICAL
  advisories). The scanner image runs `apk upgrade` and upgrades pip/setuptools/wheel
  before its tool self-test. Results per image are in `docs/SECURITY-ACCEPTED-RISK.md`.
  backend, dashboard and the **default scanner image** have no HIGH/CRITICAL findings
  (image-risk PASS). The default scanner image got there from 847 findings (21 CRITICAL)
  at the first 0.2.0 build, then 48. The opt-in **scanner-extended** image does not pass:
  28 HIGH/CRITICAL findings (1 CRITICAL) as of the 2026-10-29 trivy DB (27 before its update), all disclosed. It is not a release artifact. See
  "Scanner image split" below.
- Scanner image build repaired for clean builds: `license_finder` pinned to 7.2.1 with
  `ruby-dev` available for its native extension, and `pluggy<1.7` in the ScanCode venv
  (pluggy 1.7.0 breaks ScanCode 32.0.2 at import).

### Scanner image tools (2026-10-29)
Pins move to the newest upstream release published at least 14 days earlier (cutoff
2026-10-15). The 18 Go tools are now **built from their release source** in a new
`gotools` stage (`backend/scanner-go-tools/`: `tools.txt` pins, `floors.txt` minimum
fixed module versions, `build.sh`) with one pinned toolchain (go1.27.2 at first, go 1.27.3 since the image split below); the newest vendor
binaries were measured first and still carried fixable stdlib and module advisories.

| Tool | Before (cabd81b) | Now | How installed now |
|---|---|---|---|
| nuclei | 3.7.0 | 3.11.1 | Go source build |
| trivy | 0.74.0 | 0.76.0 | Go source build |
| grype | 0.118.0 | 0.120.1 | Go source build |
| syft | 1.51.1 | 1.54.1 | Go source build |
| cosign | 3.0.6 | 3.1.3 | Go source build |
| opa | 1.15.1 | 1.21.2 | Go source build |
| conftest | 0.68.2 | 0.71.1 | Go source build |
| vale | 3.13.1 | 3.24.0 | Go source build (cgo, static) |
| poutine | 1.0.8 | 1.1.6 | Go source build |
| scorecard | 5.1.0 | 5.6.0 | Go source build |
| kubeconform | 0.7.0 | 0.8.0 | Go source build |
| kube-linter | 0.8.1 | 0.8.3 | Go source build |
| ffuf | 2.2.1 | 2.3.0 | Go source build |
| gosec, gitleaks, dockle, actionlint, dalfox | 2.29.0, 8.30.1, 0.4.15, 1.7.12, 2.13.0 | unchanged | Go source build (was vendor binary / `go install`) |
| PMD | 7.24.0 | 7.28.0 (bundled guava swapped 33.7.1 → 33.7.2) | SHA-256-pinned zip |
| .NET runtime (for RESTler) | 8.0.30 | 8.0.33 (8.0.32 until 2026-11-04: a cooldown exception, see the 2026-11-04 entry) | SHA-512-pinned tarball |
| npm CLI | 10.8.2 (node 20 bundle) | 11.21.1 | `npm install -g npm@11.21.1` |
| newman | unpinned (6.2.3) | 6.2.3 | `npm ci` from `backend/scanner-newman` (with overrides) |
| cdxgen | 12.8.3 | 12.8.6 | lockfile with new overrides incl. zod 4 (`backend/scanner-extended-tools` since the image split) |
| Allure | 2.39.0 | **removed** | — |
| newman-reporter-htmlextra | latest | **removed** | — |

Removed because nothing in the image uses them: Allure (the pipeline stopped calling it
in v2), newman-reporter-htmlextra (the newman adapter uses the `json` reporter), pip
inside the ScanCode venv (build-time only), and cdxgen's `golem` and `trustinspector`
plugin binaries (used only by `evinse` and on darwin/windows respectively).
`backend/scanner-tools` overrides now also cover zod 4, http-cache-semantics 4.3,
undici 7.30, basic-ftp 6, @azure/msal-node 7, brace-expansion (per major), adm-zip,
axios 0.34, compression, follow-redirects, proxy-addr, source-map-js and @grpc/grpc-js.

### Scanner image split (2026-10-29)
`backend/Dockerfile.scanner` now builds two images from one shared `scanner-base` stage:

- **`scanner`** is the default. It is the last stage, so `docker compose up` and an
  untargeted `docker build` produce it. It passes image-risk: 0 blocking and 0 accepted
  findings, down from 48.
- **`scanner-extended`** is opt-in. Select it with
  `docker compose -f docker-compose.yml -f docker-compose.scanner-extended.yml up -d --build scanner`.
  It adds the tools below. image-risk exits 1 on it with 28 findings (27 before the 2026-10-29 trivy DB update), which is accepted
  only because the image is opt-in and every finding is disclosed in
  `docs/SECURITY-ACCEPTED-RISK.md`.

| Tool | Image now | Why |
|---|---|---|
| grype, dockle | extended | `github.com/docker/docker` CVE-2026-41567/-42306, no fixed version on that module path |
| poutine | extended | go-git/go-billy v6 pseudo-versions; the fixed tags do not compile with poutine 1.1.6 |
| dalfox | default again since 2026-11-05 (extended from 2026-10-29) | echo/v4 4.15.3 (1 CRITICAL, 3 HIGH, later 4 HIGH) until the 4.16.1 floor, taken on 2026-11-05 when it left the cooldown (see the 2026-11-05 entry) |
| newman | extended | faker 5.5.3 and node-forge 1.4.0, no compatible fix |
| cdxgen (+ @appthreat/atom) | extended | atom's jars are pinned exactly by cdxgen; body-parser 2.3.0 until 2026-11-05 |
| pa11y, pa11y-ci, backstopjs | extended | extract-zip via @puppeteer/browsers 2.x, no fixed release; backstopjs also pulls body-parser 1.20.8 through express |
| checkov | extended | ecdsa CVE-2024-23342, never fixed |
| LicenseFinder | extended | requires rubyzip < 3; rubyzip 2.4.1 carries CVE-2026-85396 |
| pip | extended (removed from the default image) | every pip release vendors urllib3 2.7.0, msgpack 1.1.2 and setuptools 70.3.0 |
| the other 14 Go tools (gosec, nuclei, trivy, syft, gitleaks, cosign, opa, conftest, vale, scorecard, kubeconform, kube-linter, actionlint, ffuf) | default | rebuilt with **go 1.27.3**, which clears stdlib CVE-2026-111943. **Exception to the 14-day cooldown**: 1.27.3 was released 2026-10-19, 10 days before the build |
| Go toolchain (`go`, for gosec at scan time) | default | **go 1.27.3 from the `gotools` stage** at `/usr/local/go`, replacing Alpine's apk `go` 1.25.10, whose `go`, `gofmt` and 7 `pkg/tool` binaries each carried 14 fixable HIGH stdlib advisories that image-risk never saw (see below). Same cooldown exception. `GOTOOLCHAIN=local` |
| npm CLI | default | npm 11.21.1 with its bundled undici swapped 6.29.0 → 6.29.1 (SHA-256-pinned). **Exception to the 14-day cooldown**: 6.29.1 was published 2026-10-15T14:19Z, 13 days 18 hours before the 2026-10-29 build |

On the default image, the scanners for those tools **skip loudly**. The result is
`skipped: true` with `skipReason: 'tool_not_installed'` and a `skipHint` that starts
"Requires the scanner-extended image". The score counts it as a coverage gap; the
scanner never reports a clean result and never runs the missing tool
(`backend/src/services/scanners/extended-image.ts`). The check runs after each scanner's
own applicability checks. So, for example, pa11y with no target URL still reports
`no_target_url`, and dockle without a container image still runs its Dockerfile checks,
which never needed the binary. Two scanners use pip:

- **pytest** skips when the target declares dependencies (requirements.txt or
  pyproject.toml), and otherwise runs.
- **libyear** runs its npm leg and states that the Python leg did not run.

The scan profiles are unchanged and all of them run on the default image.
Of the 19 scan profiles (the 17 in `PROFILE_SCANNERS` plus `full` and `deep`), **7 run fully on
the default image**: `quick`, `performance`, `ai-security`, `database`, `chaos`, `pr` and
`pre-commit`. The other **12** include at least one extended-only scanner, so on the default
image they report it as a gap and their score is held at the gap cap: `standard` (grype,
checkov), `comprehensive`, `security`, `api` (newman), `frontend` and `usability` (backstop,
pa11y), `supply-chain`, `compliance`, `full`, `deep`, and `ai-code-quality` / `unit-test`.
The last two gap only through pytest/libyear, so only on targets that declare Python
dependencies.

Node tool lockfiles: `backend/scanner-tools` lost cdxgen, backstopjs, pa11y and pa11y-ci.
That was a pure prune; no remaining package changed version. The four moved tools now
live in the new `backend/scanner-extended-tools` lockfile, built with the same overrides
and the same 2026-10-15 resolution cutoff. (That cutoff is a calendar day: a package
published late on 2026-10-15, such as npm 11.21.1 at 15:45Z, was 13 days 16 hours old at
the 2026-10-29 build, so strictly an exception to the 14-day cooldown too.) The scanner-image workflow builds both
targets and also triggers on `backend/scanner-tools/**` and
`backend/scanner-extended-tools/**`. Renovate's "scanner node tools" group covers both
lockfiles.

Options still open for the extended image, recommended option first:

- **Done 2026-11-05:** echo raised to 4.16.1 and dalfox moved back to the default image
  (the 2026-11-05 entry). Still open: the body-parser overrides.
- **grype and dockle:** drop them, since trivy covers SCA and hadolint plus trivy cover
  Dockerfiles. Otherwise wait for an upstream fix.
- **poutine:** wait for a release on the fixed go-git tags.
- **newman:** drop it (schemathesis covers schema-driven API tests) or keep it as is.
- **pa11y:** move the scanner base to node 22 and use pa11y 10 / pa11y-ci 5 (no
  extract-zip). Replace backstopjs, which has had no release since 2024-09.
- **cdxgen:** wait for a release on a fixed atom. Syft keeps SBOMs in the default image.
- **checkov:** keep it as is. trivy misconfig covers part of IaC in the default image.
- **LicenseFinder:** drop it; ScanCode reports licences in the default image.
- **pip:** wait for a pip release that vendors fixed libraries.

### Image-risk blind spot: OS-package-owned language binaries (2026-10-29)
`trivy image`, and so image-risk, matches binaries that belong to an apk package only
against Alpine's secdb, never against the Go/Rust module info compiled into them. The
apk `go` 1.25.10 toolchain (removed above) was invisible to it for that reason. Found by
extracting every apk-owned ELF file from the images and running `trivy rootfs` on them; the
method and per-image results are in `docs/SECURITY-ACCEPTED-RISK.md` ("Blind spots").
The same sweep found the **node 20.20.2 runtime** in every image (scanner,
scanner-extended, backend, dashboard). trivy does not fingerprint the node binary, and
Node 20 has been end-of-life since 2026-04-30, so Node's security database no longer
assesses it: it lists 9 HIGH core advisories against 22.x, 24.x and/or 26.x (patched in
22.23.4 / 24.22.1 / 26.12.1) that do not mention 20.x either way.

**All four images now run node 22.23.4 (LTS) on alpine 3.23** (`node:22.23.4-alpine3.23`,
pinned by digest). 22.23.4 was released 2026-10-20, so this is an **exception to the
14-day cooldown**: it was 9 days old at the 2026-10-29 build. The cooldown-eligible 22.23.3
lacks the fixes for CVE-2026-105482, -106069 and -111497 (HIGH). The npm CLI in the scanner
image stays at 11.21.1 with the undici 6.29.1 swap. The backend and dashboard images still
remove npm.

**gosec on the new toolchain.** The first build with go 1.27.3 in the image lost gosec's
taint rules without any error: gosec v2.29.0 links golang.org/x/tools v0.49.0, which
cannot read go 1.27's export data (version 5). gosec then fails to type-check the target,
skips SSA, and still reports its AST rules (on the e2e fixture: 3 issues instead of 4, no
G702). Fixed with a golang.org/x/tools v0.50.0 compatibility floor
(`scanner-go-tools/floors.txt`; published 2026-09-08) and a build-time gosec self-test
in `Dockerfile.scanner` that fails the build unless an AST rule (G401) and a taint rule
(G702) both fire with no type errors.

### gosec runs that could not type-check the target are a coverage gap (2026-10-29)
When gosec cannot load or type-check a package it reports "Golang errors" in its JSON,
skips SSA there and so skips its taint rules, but still emits AST findings. The adapter
ignored that key, so such a run looked complete. It now returns `skipped: true`,
`skipReason: 'analysis_incomplete'` (a new GAP reason in the backend, the OpenAPI enum and
the dashboard), with the error and file counts and the first error in `skipHint`. The
findings gosec did produce are kept (`backend/src/services/scanners/gosec.ts`; test with
real gosec output: `gosec.load-errors.test.ts`).

### Six more adapters no longer report a clean scan when their tool did not run (2026-10-29)
Each was measured in the scanner image reporting `covered` with 0 findings when its tool
did not run or could not analyse its input. Each now reports a coverage gap. Every case
has a test fed with the tool's REAL output for that failure, captured in the image
(`backend/src/services/scanners/tool-errors.loud.test.ts`, fixtures in
`__fixtures__/tool-errors/`), and a mutant that restores the old behaviour fails it.

| Scanner | Failure | Before | Now |
|---|---|---|---|
| bandit | a file fails to parse (`errors[]`) | covered | `analysis_incomplete`, findings kept |
| PMD | a file fails to parse (`processingErrors`) | covered, 0 | `analysis_incomplete` |
| checkov | `summary.parsing_errors` > 0 | covered, 0 | `analysis_incomplete` |
| knip | `npx --yes knip` offline (`EAI_AGAIN`) | covered, 0 | `tool_unavailable_offline` (new GAP reason); other no-report failures are `errored` |
| c8 | `npx jest` offline: the summary holds only `total`, 0 lines | covered, 0 | `tool_unavailable_offline` (or `analysis_incomplete` when it is not a network failure) |
| playwright | no Playwright browser / `browserType.launch` fails | covered, 0 | `tool_not_installed` |

The shared shape is in `scanners/analysis-incomplete.ts`. jest and stryker were already
loud (`errored`) offline. opengrep and eslint-security still do not read their tools'
error channels (`errors[]` at `opengrep.ts:31`; `errorCount` at `eslint-security.ts:27`).
A run where every file fails is already caught by the pipeline's non-vacuity gate; a
partially failing run is not, and is not changed here.

### Playwright, jest and stryker follow-ups (2026-10-29)
- **Playwright, every mode.** The browser probe now runs before every Playwright path. That
  includes the smoke test (target URL set, no tests), which used to skip the probe and
  report covered with a fabricated "missing security headers" finding. The runner is the
  image's pinned `@playwright/test` 1.63.0 (`/opt/scanner-tools/node_modules/.bin/playwright`),
  never `npx playwright`. From /scan-target, npx ignored PATH and fetched an unpinned
  playwright: offline it failed with `EAI_AGAIN`, online it got 1.64.1, which reported
  "No tests found". Both used to read as covered with 0 findings. A run with no JSON
  report is a gap: `tool_unavailable_offline` on a registry error, else
  `analysis_incomplete`. So is a run with top-level errors or 0 tests
  (`analysis_incomplete`), or a browser that cannot launch (`tool_not_installed`).
- **jest** read the in-process API's field names (`testResults`, `testFilePath`,
  `failureMessage`), but `jest --json` writes `assertionResults`, `name` and `message`.
  Every real run threw "suite.testResults is not iterable" and ended `errored`.
- **stryker** passed `--jsonReporter.fileName`, which Stryker rejects ("unknown option").
  It now reads the json reporter's default `reports/mutation/mutation.json`.
- **jest and stryker** both ran `npm install` under the image's `NODE_ENV=production`,
  which skips devDependencies, so the target's own jest was missing ("jest: not found" in
  Stryker's dry run). Both now use `npm install --include=dev`.
- Tests: `browser-and-runners.test.ts`, with real outputs captured in the current image.
  The positive controls are a jest report with 2 passing and 1 failing test, and a Stryker
  report with 8 mutants (3 killed, 5 survived). Six mutants restoring the old behaviour all
  fail it.
- **checkov** (extended image) is now pinned to 3.4.0, the release previous builds
  resolved. It was installed unpinned, and a rebuild on 2026-10-29 sent pip backtracking
  through older releases (40+ minutes, down to 2.0.x) before it was stopped.

### No shell for project input; reports come from this run; one version (2026-10-29)
- **Shell injection (security).** The Playwright smoke test pasted the target URL into
  `node -e "…"` and ran it through `exec()`, so a URL containing `$(…)` or backticks ran
  commands in the scanner container. The URL is now a process argument to a constant
  script (`execFile`, no shell), and only an `http(s)` URL is accepted. The same pattern
  was fixed in 27 more adapters, which now pass every value from the project (target and
  login URLs, container image references, file names and spec paths found in the repo)
  as one argv element through `backend/src/services/scanners/argv-exec.ts`. A rejected
  value fails the scanner loudly ("refused to run"), never a clean pass. Tests:
  `smoke-injection.test.ts` and `shell-injection.test.ts` run real processes with `$(…)`,
  backtick, `;`, quote and newline payloads and assert that no marker file appears.
- **Playwright smoke with an unlaunchable browser** reported covered with a fabricated
  "missing security headers" finding, because `|| echo '{}'` turned a failed run into an
  empty result. A launch failure is now `tool_not_installed`, and a run with no result is
  `analysis_incomplete`, both with 0 findings.
- **Playwright test results** were matched on `status === 'failed'`, a value Playwright's
  JSON reporter never writes at the test level (`expected`, `unexpected`, `flaky`,
  `skipped`), so a failing test read as clean. Failures are now `unexpected` tests or
  `failed`/`timedOut` results, and nested `describe()` suites are walked.
- **Stale and planted reports.** Reports read back from a fixed `/tmp` path (jest,
  fast-check, cdxgen, jscpd, pytest, scancode, sqlmap, AFL++, c8, BackstopJS, dalfox,
  ffuf) are now written to a new private directory per run, which is removed afterwards
  (`report-files.ts`). The worker serves many scans, so a run whose tool wrote nothing
  used to read the previous scan's report. Reports inside the scanned repo (Stryker,
  pitest, BackstopJS, mutmut state) are moved aside before the tool runs. c8 no longer
  reads coverage files committed in the repo. A tool that wrote no report (jscpd,
  fast-check, BackstopJS, AFL++, dalfox, ffuf), or a mutmut run with no mutants, is now
  an error rather than a clean result. Tests: `report-files.test.ts`, plus a guard that
  fails if a fixed `/tmp` report path comes back.
- **Versions.** `codehardener --version` printed 0.1.0, and the Python, Node and Go SDKs
  sent 0.1.0 in their User-Agent. The CLI now reads `cli/package.json`, and the Python
  SDK reads `pyproject.toml` (or its installed metadata). The Node and Go SDKs export one
  constant each (`SDK_VERSION`, `Version`), checked by `version-consistency.test.ts`.

### A finding needs a real result; a clean result needs a real run (2026-10-30)
- **dalfox reported an XSS that did not exist.** dalfox 2.13 writes `[{}]` both for a
  clean target and for one it could not reach, and the adapter turned that `{}` into a
  medium "DALFOX-XSS Potential XSS: unknown parameter via unknown" (CWE-79). An entry
  now becomes a finding only if it carries a `type` and a parameter, payload or PoC.
  Whether the target was tested is read from dalfox's own log: its `Finish Scan!` line
  (with its issue count) means the scan ran, and `[E] Request to … failed` with no
  finish line means `target_unreachable` (a coverage gap, never covered). A run with
  neither is an error. Fixtures are real dalfox 2.13 captures (clean, unreachable,
  reflecting) in `backend/src/services/scanners/__fixtures__/dalfox/`.
- **API spec paths could leave the scan target (security).** `openapiSpecPath` is free
  text, and `../../etc/passwd` or `/etc/passwd` reached schemathesis as a covered run;
  spectral and RESTler read the same setting. The path, configured or detected (a
  committed symlink counts), is now resolved with `realpath` and refused, loudly
  ("refused to run … outside the scan target"), when it resolves outside
  `/scan-target`, for absolute paths, `..` and links alike
  (`scan-target-path.ts`). The refused tool is never started.
- **DAST scanners ran against a target that did not answer.** The pipeline computed
  target reachability and nothing read it. It now probes the target once (any HTTP
  status counts as answering; HEAD, then GET) and reports zap, nuclei, dalfox, ffuf,
  sqlmap, axe-core, pa11y and RESTler as `target_unreachable` without starting them when
  it does not answer. Scanners that read the repository still run.
- **Kubernetes manifests were never detected.** The image's busybox `grep` rejects
  `--include` and `-Z`, so kubeconform, kube-linter and giskard's detection always failed
  and a repository with a valid Pod read as "no Kubernetes manifests". Detection is now
  a Node file walk (`file-walk.ts`; does not follow symlinks, skips `node_modules`,
  `.git`, `vendor`, `dist` and similar). kubeconform receives the manifest paths as argv
  after `--` (no `xargs`, no shell). A schema it cannot download offline is reported
  as `tool_unavailable_offline` with nothing validated, not as an invalid-manifest
  finding. Empty output, or a summary that counts 0 resources, is an error.
  kube-linter's empty or `{}` output is an error, not "No issues found".
- **jscpd could not run on arm64.** jscpd 5.x is a per-platform Rust binary with no
  linux/arm64 musl build ("Unsupported platform linux/arm64" in both images). It is
  pinned to 4.3.0, the pure-TypeScript line (`npm audit --omit=dev` for
  `backend/scanner-tools` is unchanged at 3 low, 7 moderate, 0 high, 0 critical). The
  image self-test now runs `jscpd --version` without a fallback, so a jscpd that cannot
  start fails the build. jscpd 4 writes no report when it has nothing to compare; the
  adapter then asks `jscpd --debug` how many files it would read: 0 is
  `no_matching_files` (not applicable), anything else an error. A placeholder duplicate
  (`{}`, no file names, `lines: 0`) is dropped instead of becoming "undefined lines
  between and", and a report counting 0 sources is an error. "Unsupported platform" or
  a missing binary is `tool_not_installed`.
- **schemathesis never ran.** The images ship schemathesis 4.32.7, which rejects the
  options the adapter passed (`--validate-schema`, `--dry-run`, `--stateful=links`,
  `--hypothesis-max-examples`; exit 2), and that rejection was reported as covered.
  The adapter now uses the 4.x CLI (`--url`, `--max-examples`, `--report=json`) and reads
  the run report: findings come from its `failures` (check code and operation), and a
  run that tested 0 operations, did not complete, or wrote no readable report is an
  error quoting the tool. Connection failures are `target_unreachable`. schemathesis
  needs a running API, so without a target URL it is a `no_target_url` gap; the spec's
  security-definition check still runs and keeps its finding.
- **BackstopJS never ran in the extended image, and it reported a page that never
  loaded as passing.** Its bundled puppeteer looked for a Chrome build the image does
  not ship; it now uses the image's Chromium (`PUPPETEER_EXECUTABLE_PATH`). BackstopJS
  marks a pair whose page failed to load (`engineErrorMsg: net::ERR_…`) as "pass"; such
  a pair is now not compared, and if no pair was compared the result is
  `target_unreachable` (network errors) or an error. In auto-config mode the report's
  existence was the only check. Both modes now read the report, and a report listing no
  scenario is an error.
- **Every other adapter was audited for the same two defects** (a finding built from an
  empty, placeholder or default-valued entry; a clean result with nothing demonstrably
  analysed), against real tool output captured in the scanner images. Fixed, each with
  tests and a mutant that restores the old behaviour:
  - *Placeholder entries no longer become findings*: ffuf (`/unknown`; also reads ffuf
    2.3's `content-type` key), newman, sqlmap (a vulnerable run reported parameter
    `unknown`), pa11y, zap, cdxgen, syft, actionlint, oxlint (real rule ids instead of
    `OXLINT-UNKNOWN`), vale, knip (one finding per listed issue instead of "Type:
    undefined"), opa, conftest, falco, c8, pitest, stryker (only tested mutants are
    scored), scorecard (a check scored -1 is not a finding), toxiproxy.
  - *A tool failure is not a defect in your code*: jest, pytest, mutmut, pitest and
    stryker turned a failed `find` into "no tests found"; AFL++ turned a build failure
    into FUZZ-001; cosign reported offline runs and unsigned images (v3's "no signatures
    found") as verification failures; hypothesis reported ordinary test failures as
    property counterexamples; selenium-gen attached a finding to its own skip.
  - *Nothing analysed is not clean*: newman, artillery, axe-core (it audited Chrome's
    own error page for an unreachable target), lychee (lychee 0.23 writes broken links to
    `error_map`, so no broken link was ever reported), pa11y-ci, zap (`site: []`),
    cdxgen and syft (0 components), grype and trivy (a failed leg), socket, scancode
    (scancode 32 writes `license_detections`, so licenses were never reported),
    license-finder, libyear (npm's offline error object was read as a package),
    package-validator (an unreachable registry counted as "package exists"), typos,
    poutine (poutine 1.1.6 puts findings in `findings`, so none were ever reported),
    hadolint, dockle, flyway, wiremock, pact, gatling, phpstan, in-toto (the
    verification call was a no-op that always passed), giskard (`giskard.scan` does not
    exist in the image's giskard), playwright (skipped tests counted as run), fast-check,
    allure. Each now reports `analysis_incomplete`, `tool_unavailable_offline`,
    `target_unreachable` or an error.
  - Not changed, because the tool is in neither image and its output could not be
    verified: cargo-audit, dotenv-linter, allure's flaky list.

### Each scanner reads its own tool's account of the run (2026-10-30)
Each item below was checked against the tool in the scanner image, offline, with
loopback test servers. Fixtures are those captures.
- **A live target on a "bad port" was reported unreachable.** The reachability probe
  used `fetch`, and undici refuses the WHATWG bad ports (6000, 6665-6669, 5060/5061,
  10080 and others) with "bad port". So every URL-only DAST scanner was skipped for an
  app that was answering. The probe now sends one HEAD (then GET) with `node:http` /
  `node:https`. Any status counts as an answer; a closed port, a timeout or an invalid
  URL does not.
- **dalfox errored on clean pages.** dalfox 2.13's headless step panics ("close of
  closed channel", exit 2, no finish line) against Python stdlib servers and 404/500
  pages. After a panic the adapter re-runs once with `--skip-headless` into a fresh
  file, and says so in the evidence: DOM-based XSS was not verified in a browser. A
  difference between dalfox's `[issues: N]` and the findings read from its JSON is now
  `analysis_incomplete`, not just a log line.
- **spectral linted nothing.** spectral ships no default ruleset. Without `--ruleset` it
  exits 2 ("No ruleset has been found") and prints no JSON, which read as a clean run.
  The adapter now writes `extends: [["spectral:oas", "recommended"]]` to a private temp
  dir and passes it with `--ruleset`. Repository rulesets are not loaded, because they
  can run JavaScript. An exit code other than 0 or 1, or output that is not JSON, is an
  error; a file spectral cannot read as OpenAPI (`unrecognized-format`) is not linted.
- **kube-linter reported a covered run with nothing to check.** In a repository whose
  manifests are only custom resources (a CRD, an Argo `Application`), kube-linter has no
  check that applies, and the adapter reported covered with `filesAnalyzed: 1`. Such a
  repository is now not applicable (`no_k8s_manifests`). The count is of manifests whose
  kinds kube-linter checks, and the always-0 "checks run" text is gone.
- **ffuf reported a catch-all server as 4,752 hidden endpoints, and an unreachable
  target as clean.** ffuf now runs with `-ac` (auto-calibration), so a server that
  answers 200 for every path gives no findings while a real page of a different size
  still does. ffuf exits 0 whether or not a request got through, so the adapter reads
  its final `Progress: [N/M] … Errors: E` line:
  - every request failed: `target_unreachable`;
  - some failed, or not every word was sent, or calibration did not happen:
    `analysis_incomplete`, with the findings kept;
  - no progress line: an error.
- **sqlmap reported an unreachable target as clean.** sqlmap also exits 0 either way.
  The adapter now reads its log:
  - `unable to connect` before any test: `target_unreachable`;
  - lost connection mid-scan: `analysis_incomplete`;
  - "no forms found at the given target URL": `analysis_incomplete`, because no
    parameter was tested;
  - any other `[CRITICAL]` line, or no `ending @` line: an error.

  A `[CRITICAL]` line that announces a retry is not a failure on its own.
- **vale wrote through a committed symlink (security).** With no `.vale.ini`, the
  adapter ran `echo … > /scan-target/.vale.ini`. `existsSync` is false for a dangling
  symlink, so a committed `.vale.ini -> /outside/path` made the scanner create that
  file outside the target. The default config is now written to a private temp dir
  (exclusive create, 0600) and passed with `--config`. A repository `.vale.ini` is used
  only if it is a regular file. A sweep of every adapter for writes into the scan
  target found no other config or report written there. Two remaining writes are left
  as they are: AFL++ builds the project in `build-afl/`, which runs the project's own
  build anyway, and the report move-aside renames a planted report, which renames a
  link rather than following it. ruff wrote its own `.ruff_cache/` into the target and
  could read a committed one; it now runs with `--no-cache`.
- RESTler, which neither image ships, reports `tool_not_installed` instead of an empty
  run. toxiproxy no longer turns the absence of a chaos-test config into an info
  finding: with no config it is not applicable, and the database line it noticed is in
  the hint.
- The scanner image self-test now fails the build when a shared tool is missing or
  broken. It used to print "optional" or "available" after a failed check. Four
  exceptions are marked EXCEPTION in `Dockerfile.scanner`: RESTler, PHPStan,
  cargo-audit and dotenv-linter, whose installs are best-effort or absent. Their
  adapters report the absence at scan time. mutmut is checked by import, because
  `mutmut version` crashes outside a project. pact is checked with `--help`, because
  pact has no `--version` flag. The ffuf wordlist is checked as well.
- Test fixtures use a documentation address (192.0.2.53) for the container DNS
  resolver.
- **nuclei never had a template it could read.** The build ran
  `nuclei -update-templates` as root, into `/root/nuclei-templates` (14,104 templates).
  The scanner runs as the `scanner` user and cannot open /root (mode 0700), so every
  nuclei run in the image reported `no_scanner_templates`. The build now unpacks a pinned
  release instead: nuclei-templates v10.5.1, checked against its SHA-256 (build args
  `NUCLEI_TEMPLATES_VERSION` / `NUCLEI_TEMPLATES_SHA256`, recorded in the image label
  `org.codehardener.nuclei-templates.version`). It goes to `/opt/nuclei-templates`, owned
  by root and world-readable, and the adapter looks there by default. Both final images
  check, as the `scanner` user, that the templates can be read. With the directory
  missing or empty, the result is still `no_scanner_templates`.

### Scanners stay inside the target and inside their time limit (2026-10-30)
- **spectral fetched remote `$ref`s and read files outside the target (security).** Now
  that spectral really lints, its default resolver followed every `$ref` the scanned spec
  named: `$ref: http://…` was fetched from inside the scanner (a request the scanned
  repository chooses), and `../../../../etc/os-release` was read. The adapter now passes its
  own resolver (`--resolver`, written to the private temp dir). It refuses `http`/`https`
  refs without a request, and reads a file ref only when the file's real path (symlinks
  followed) is inside the scan target. A refused ref is not a finding: it is a part of the
  spec that was not linted, so the result is `analysis_incomplete` and names the ref, with
  the other findings kept. Refs inside the target (multi-file specs) still resolve.
- **kube-linter counted a custom resource as a workload.** A KEDA `ScaledObject`
  (`scaleTargetRef.kind: Deployment`), a VPA (`targetRef`) or a Crossplane `Composition`
  (an embedded Deployment) was "lintable" because every indented `kind:` line counted, and
  kube-linter, which has no check for them, returned `Reports: null` that read as covered.
  Only the top-level `kind` of each YAML document counts now (parsed with js-yaml; a
  `kind: List` adds its items; a Helm template that does not parse falls back to a `kind:`
  key at column 0). The whole manifest is read (up to 32 MiB), so a Pod after a large first
  document is found; a larger file makes the result `analysis_incomplete`.
- **nuclei installed unpinned templates and ran past its limit.** Without `-duc`, a
  networked run installed the newest templates into `~/nuclei-templates`, which was the
  adapter's first default root, beside the pinned, SHA-checked set. nuclei now runs with
  `-duc` and `~/nuclei-templates` is no longer a root. A full-template run took 298 s
  against a loopback node server and was killed at the 300 s limit against a Python one.
  About 180 s of that was nuclei waiting for input on its stdin: node's `execFile` leaves
  a child's stdin an open, idle pipe, and nuclei reads targets from stdin until its
  3-minute `-input-read-timeout`. `execFileNoThrow` (used by `runTool`) now closes the
  tool's stdin at start, since nothing is ever written to it. By default the templates
  tagged `fuzz`, `dos` and `intrusive` are skipped and the request timeout is 5 s
  (nuclei's default is 10 s). Measured in the image: 96-97 s against the node server and
  205-218 s against the Python one; the full set, which `NUCLEI_FULL_TEMPLATES=1` runs,
  took 105 s and 231 s. The evidence states the selection.
- **license-finder wrote into the scanned tree, and through a committed `lf_logs` symlink
  (security).** license_finder writes its package-manager logs to `./lf_logs` by default.
  They now go to a private temp dir (`--log-directory`), removed after the run, and the
  tool runs without a shell. A write sweep that lists every adapter's argv and output flags
  from the source, plus a run of every adapter in both images against a target full of
  dangling and live symlinks at common cache, report and log names, found no other write
  into or through the target.
- **dalfox's retry could double its time.** After a headless-step panic the
  `--skip-headless` retry had its own 180 s, so the worst case was 360 s, more than the
  example `SCANNER_TIMEOUT_MS=300000`. The retry now gets only what is left of one 180 s
  budget; with less than 30 s left there is no retry, and the result is an error.
- Tests now cover an https target with a self-signed certificate in the reachability probe,
  dalfox reporting fewer issues than were read, ffuf sending fewer requests than planned
  with no errors, sqlmap's login-run and main-run combinations, and RESTler printing
  warnings while installed.
- The extended image's self-test can be forced to re-run with
  `--build-arg SELFTEST_NONCE=<new value>`, so a build log shows it executed.

### kube-linter finds what it lints; nuclei stops using Interactsh; SIGKILL after SIGTERM (2026-10-30)
- **kube-linter called an Argo Rollout covered.** `Rollout` was in the list of kinds
  kube-linter checks, but kube-linter 0.8.3 reports nothing for one: the pod template that
  gives 4 reports as a Deployment gives 0 as a Rollout. Each listed kind was run through raw
  kube-linter in the scanner image with a minimal manifest; every other one gets reports.
  A repository of Rollouts only is now not applicable, and a Rollout is not counted in
  `filesAnalyzed`.
- **kube-linter missed manifests whose first 2 MiB had no `kind:`.** Discovery still read
  only a file's first 2 MiB, so a Pod after a 3 MiB comment header or settings document was
  "No Kubernetes manifests found". Each YAML file is now streamed whole (up to 32 MiB), and
  the same pass both finds the manifest and reads its kinds. A file larger than 32 MiB makes
  the result `analysis_incomplete`, whether or not the part read was a manifest.
- **A manifest saved with a UTF-8 BOM was never found.** The BOM is dropped before the
  markers and kinds are read (also in kubeconform's discovery).
- **Many large manifests used gigabytes and blocked the event loop.** 49 manifests of about
  30 MiB plus a Pod took 2,744 MiB RSS and blocked the event loop for 17.7 s, because every
  file's text was kept and parsed at once. The scan now holds one document (a document over
  1 MiB is not parsed; its kind is its column-0 `kind:` line) and one 1 MiB chunk at a time,
  and reads at most 128 MiB across all files. Files past that budget are not read and are
  named in a loud `analysis_incomplete`, as is a `kind: List` or flow-style document too
  large to parse.
- **nuclei registered with a third-party Interactsh server (security).** On a networked run
  nuclei registered with the public Interactsh server `oast.online`, and its out-of-band
  payloads made the target call that server. nuclei now runs with `-ni`.
  `NUCLEI_INTERACTSH=1` turns out-of-band testing back on, and the evidence says which ran.
- **A tool that ignored SIGTERM held its adapter past the budget.** At the timeout the tool
  gets SIGTERM; one still running 5 s later now gets SIGKILL, and the call fails then. A
  dalfox retry that traps SIGTERM ends errored at the 180 s budget plus 5 s.

### nuclei sends nothing beyond the target; timeouts kill the whole tool (2026-10-30)
- **nuclei sent the target's name to third parties (security).** The README said nuclei
  sends its requests to the configured target only; it did not. In a network namespace where every address
  routes to a logger, a default scan of a hostname target sent DNS lookups for that name
  (including `<selector>._domainkey.<target>` DKIM lookups) straight to 8.8.8.8, 8.8.4.4,
  1.1.1.1 and 1.0.0.1, bypassing the container's resolver, and templates such as
  `rdap-whois` (www.rdap.net) and `azure-domain-tenant` (login.microsoftonline.com) send
  the target's name to those services. A default scan now reaches only the target:
  - the image build classifies every template in the pinned store
    (`backend/src/services/scanners/nuclei-scope.ts`) and writes the ones that are not
    provably on-target to `/opt/nuclei-templates.off-target.txt`, which nuclei gets with
    `-et`: of 14,104 templates in v10.5.1, 2,865 are excluded (1,870 self-contained, 307
    any-host redirects, 221 headless, 207 workflows, 144 javascript, 37 code, 32 dns, 19 raw
    request lines and 17 raw `@Host:` lines naming another host, 10 paths naming another
    host, and 1 calling nuclei's `public_ip()` DSL helper, which fetches
    checkip.amazonaws.com: found by the same measurement with `NUCLEI_FULL_TEMPLATES=1`).
    `resolve()` calls are excluded the same way (no v10.5.1 template makes one). Template
    roots added with `NUCLEI_TEMPLATES_DIR` are classified at scan time (but see the
    next entry: only regular `.yaml` files were);
  - the dns, whois, javascript, code and headless protocols are excluded (`-ept`);
  - DNS goes only to the nameservers in the container's `/etc/resolv.conf` (`-r`, `-sr`).
    With no nameserver there, or with the image's list missing or empty, nuclei is not
    run and the scan says why.
  Measured again with these settings, for a hostname target, an IP target and the full
  template set: packets went only to the target, and DNS only to the container's resolver
  for the target's name. `NUCLEI_OFF_TARGET=1` (exactly `1`) runs the excluded templates
  and protocols with nuclei's own resolvers. The README lists what each opt-in sends.
- **kube-linter stopped reading after 50 manifests, silently.** 60 CustomResourceDefinitions
  before `config/manager/manager.yaml` (the kubebuilder layout) gave "not applicable"
  while raw kube-linter reports 4 problems. The 50-manifest cap is gone.
- **Tiny YAML documents took minutes and stalled the event loop.** 128 MiB of `k: v`/`---`
  documents took 218 s with 2 s stalls. The scan parses at most 50,000 documents; past
  that, the result is `analysis_incomplete` and names the files. Every 1,024 lines it
  checks the clock, and it yields to the event loop once 20 ms have passed without a
  yield. The longest stalls measured were 36 ms (tiny documents) and 68 ms (60,000
  small files).
- **A timeout left grandchildren running.** Each tool now runs in its own process group,
  and the timeout's SIGTERM and SIGKILL go to the whole group, in `execArgv` and in
  `execFileNoThrow` (which now runs through `execArgv`, so it gets the SIGKILL escalation
  too). A grandchild that ignores SIGTERM, or one holding the output pipe, no longer
  survives the kill or holds the call open. Two limits: a grandchild that leaves the
  group (`setsid`) is not reached, and without an init process a killed grandchild
  stays as a zombie (both addressed in the next entry).
- **A tool that exited 0 after the timeout's SIGTERM was a success.** A run that reached
  its timeout is now always reported killed, whatever its exit code. scorecard reports a
  killed run as not assessed.

### Added template roots classified as nuclei loads them; every shell tool gets the group kill (2026-10-30)
- **Templates in an added root ran unclassified when they were `.json` or symlinks
  (security).** The previous entry said template roots added with `NUCLEI_TEMPLATES_DIR`
  are classified at scan time. Only regular `.yaml` files were. nuclei 3.11.1 also loads
  `.json` templates (and `.YAML`, `.JSON`), and follows symlinked files (not symlinked
  directories).
  So `rdap-whois` added as `rdap-whois.json`, or as a symlink to a copy outside the root,
  sent the target's name to www.rdap.net on a default scan. The shipped
  `docker-compose.yml` mounts `./nuclei-templates` as such a root.
  - **What this entry classified** (superseded by the next entry: operator roots are off
    by default, and this scan-time classifier is gone). It meant to read every file
    nuclei would load from the root, but it missed a file name with a newline, and a name
    with whitespace reached through a symlinked directory. It read the paths
    `nuclei -tl` listed for the root, plus every `.yaml` and `.json` file (any letter
    case) found by following symlinked files and directories.
    nuclei lists a template under its own templates directory relative to that
    directory (the one its banner names), so those paths are resolved against it, not
    against the working directory. Each file is read through its link. A file that
    cannot be read or parsed is excluded, and so is a workflow. If nuclei cannot list
    the root, nuclei is not run and the scan says why.
  - **Measured in the egress catcher** (default flags, http target):
    - `rdap-whois` added as `.json`, or as a symlink out of the root: 6 off-target
      packets each before (DNS lookups of and TLS to www.rdap.net), 0 now.
    - A workflow in the root that pulls `rdap-whois` in, from outside or inside the
      root: 0 before and 0 now. nuclei does not run a workflow from a `-t` root, and
      workflows were already excluded.
    - An on-target template with an id of its own in the same root still runs and
      reports (positive control).
  - **The pinned store.** The image build now also reads the store's 4 `.json` files.
    `contributors.json` (not a template mapping) and `cves.json` (does not parse) are
    excluded. `TEMPLATES-STATS.json` and `helpers/payloads/swagger.json` contain no
    request, so they stay. 14,108 files are read and 2,867 excluded (was 14,104 and
    2,865).
- **A maxBuffer overflow waited for the timeout, or forever.** On overflow the group got
  SIGTERM, but no SIGKILL followed. A group member that ignored SIGTERM and held the
  output pipe kept the call open until the timeout's SIGKILL, or forever when there was
  no timeout. SIGKILL now follows `killGraceMs` after the overflow. Measured in the
  image, with a grandchild that ignores SIGTERM: no result after 15 s before, and the
  overflow error at 508–519 ms now (grace 500 ms), with or without a timeout.
- **60 call sites ran tools through `promisify(exec)`, with no group kill.** These are
  58 scanner adapters, the attestation signer (`assurance/attestation.ts`, cosign) and the
  startup tool check in `worker.ts`. All now use `execShell`
  (`argv-exec.ts`), which keeps `promisify(exec)`'s contract:
  - the shell runs the string;
  - the default maxBuffer is 1 MiB, counted in bytes;
  - a rejection carries the same fields and the same "Command failed" message.

  What changes is the kill. The shell runs in its own process group, so the timeout's
  SIGTERM, and the SIGKILL after the grace (default 5 s), reach every process it
  started. A run that reached its timeout is never a success. On a maxBuffer overflow,
  `killed` is `true` (exec leaves it unset); two further overflow differences, a `signal`
  key and a stderr overflow named as stdout, are fixed in the next entry. No source file
  imports `exec` any more. Measured in the image: a timed-out shell's background job is gone,
  and a shell that ignores SIGTERM gets SIGKILL 500 ms later. Seven converted adapters
  gave the same result before and after the change, on the same fixture.
- **Killed grandchildren stayed as zombies.** The worker's PID 1 was node, which does not
  reap orphans. The scanner service now has `init: true` in `docker-compose.yml` and
  `docker-compose.prod.yml` (replaced in the next entry by tini in the image, which
  also covers the Kubernetes Deployment), and `runInContainer` passes `--init` to every
  scan container. Measured in the image: 13 zombies after the probe without an init process,
  0 with one.
- **A process that leaves the group is not killed (limit).** A grandchild started with
  `setsid` (or its own `setpgid`) is outside the process group, so the group kill does
  not reach it. It runs until it exits, and the init process then reaps it. The
  container offers no cgroup or PID namespace per tool: the worker has no capabilities,
  `/sys/fs/cgroup` is read-only, and `unshare` of a PID or user namespace is refused
  (EPERM). This entry said nothing stronger was available; that was wrong. A process
  keeps its environment, and the next entry finds a killed run's escapees by a tag in it.

### Operator nuclei templates are off by default; no redirects; tini reaps; a killed run's escapees are killed (2026-10-30)
- **Operator template roots ran templates that contacted other hosts (security).** The
  scan-time classifier of the previous entry did not hold. A `constants:` block that
  redefines `{{RootURL}}` or `{{BaseURL}}`, a file name with a newline, and a name with
  whitespace reached through a symlinked directory each ran an off-target template on a
  default scan. Filtering arbitrary operator-written templates is not something this
  product can promise, so the model changed:
  - **A default scan loads only the pinned store and the shipped first-party ruleset.**
    The first-party file (`scanner-configs/nuclei-custom/ai-code-checks.yaml`) is loaded
    only when its SHA-256 is the shipped file's, and from a copy in the scan's own temp
    directory. `./nuclei-templates`, `NUCLEI_TEMPLATES_DIR` and any other file in
    `/configs/nuclei-custom` are not loaded. When one holds something, the result's hint
    (on every result, skipped or not) names it and says it was not loaded.
    `NUCLEI_TEMPLATES_DIR` is also removed from nuclei's own environment, where nuclei
    reads it as its templates directory.
  - **`NUCLEI_OPERATOR_TEMPLATES=1`** (exactly `1`) loads them, as written. Nothing
    classifies them, and there is no egress guarantee for them: what they contact is the
    operator's responsibility. The hint names the operator roots that ran.
  - The `./nuclei-templates` mount is commented out in `docker-compose.yml` and
    `docker-compose.prod.yml`, with the opt-in explained beside it.
  - The scan-time classifier and the `nuclei -tl` listing are removed. The image build
    still classifies the pinned store (`-et`), and the README says its rules are written
    for that store and are not a general filter.
- **Redirects are not followed (security).** Every scan passes `-dr` (nuclei 3.11.1
  `-disable-redirects`), pinned store included, so a target that redirects to another host
  causes no request there. `NUCLEI_REDIRECTS=1` (exactly `1`) lets templates follow
  redirects as they ask. `NUCLEI_OFF_TARGET=1` keeps `-dr`.
- **Measured in the egress catcher** (a network namespace where every address routes to a
  logger):
  - A default scan with every operator template from the egress tests in the
    `/nuclei-templates` mount and in `NUCLEI_TEMPLATES_DIR` (`rdap-whois` as `.json`,
    behind a symlink, under a name with a newline and with a space behind a symlinked
    directory, `constants:` redefining `{{RootURL}}`, `redirects: yes` and `redirects:
    true`) against a target that redirects off-host: no connection or DNS lookup to any
    other host, and the hint named both sources. The previous image made 16 (TLS to
    www.rdap.net, and a request to the redirect's host). With the first-party ruleset
    mounted as well, 9,861 templates loaded (9,860 without it) and an extra file beside
    it was named in the hint; with the first-party file edited, it was not loaded and
    was named.
  - The same with 53 template files and links in varied names and layouts, and 13
    placeholder overrides (`variables:`, `constants:`, a flow `set()`), each pointing at
    a second loopback address: 0 requests to it. The previous image sent 4 and 5.
  - With the opt-in, an on-target operator template ran and reported, and the off-target
    test templates, run the same way, reached the other address (26 and 5 requests), as
    documented.
  - A copy of the pinned store's `aem-cms` (`redirects: true`, run as an operator
    template, since the store's own copy is excluded) and an operator `redirects: yes`
    template, against the redirecting target: nothing sent to another host with `-dr`; with
    `NUCLEI_REDIRECTS=1`, each followed the redirect (DNS for and a request to the other
    host).
  - A default scan of the pinned store against an IP target and a hostname target: no
    connection but to the target's address and, for the hostname, its lookups at the
    container's resolver. Against the redirecting target: nothing sent to another host,
    with `-dr` and also with `NUCLEI_REDIRECTS=1`, because the store's templates that may
    follow a redirect to another host are already excluded; for the store `-dr` is a
    second layer.
- **execShell names the stream that overflowed, and adds no `signal` key.** A stderr
  overflow said "stdout maxBuffer length exceeded", and the overflow error carried a
  `signal` key that `promisify(exec)` leaves unset. Both now match exec. One difference
  stays: on overflow `killed` is `true` (exec leaves it unset), because the group was
  killed. The returned promise carries the spawned `child`, as exec's does.
- **Zombies on every runtime.** The scanner image's ENTRYPOINT is now tini (`/sbin/tini
  -s --`), so the worker is never PID 1 under compose, `docker run` or the Kubernetes
  Deployment (which sets no `command`). `init: true` is removed from both compose files;
  `runInContainer` keeps `--init` for the third-party scan images. Measured in the image
  with no `--init`: 0 zombies after the kill probe (the previous image: 17).
- **A killed run's processes outside its group are killed.** Every process a run starts
  inherits `CODEHARDENER_RUN_TAG`, unique to the run. When a run is killed (timeout or
  maxBuffer overflow), every process whose `/proc/<pid>/environ` carries that tag gets
  SIGKILL, so a grandchild that left the group with `setsid` no longer outlives the run;
  tini reaps it. Measured in the image: the `setsid` grandchild of a timed-out run is
  gone (the previous image: still running). A process that clears its own environment is
  not found.

### Every tool runs in its own home with an allow-listed environment; the scanner user owns only its scratch dirs (2026-10-30)
- **One scan's repository code could change what later scans did (security).** nuclei
  reads `~/.config/nuclei/config.yaml` (or `$XDG_CONFIG_HOME/nuclei/config.yaml`) on every
  run, even with `-config <file>`. Its `include-templates:`, `workflows:` and `proxy:` keys
  brought back excluded templates or sent the whole scan through another host. The worker's
  home lasted as long as the container, and the jest adapter runs a repository's npm
  `postinstall` as the same user. Measured on the previous image: a `postinstall` wrote that
  file, and the next default nuclei scan in the container connected to www.rdap.net. Every
  external tool now runs in a home of its own (`backend/src/services/scanners/tool-env.ts`).
  This covers `execArgv`, `execShell`, `execFileNoThrow`/`runTool`, the ZAP daemon, the
  docker CLI, git, the Playwright smoke run and the `find` probes. Each run gets `HOME`,
  `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` and `TMPDIR` in a new
  0700 directory, deleted when the run ends.
- **Tools no longer inherit the worker's environment (security).** They had all of it,
  minus a few names: database URLs, API keys, and variables tools act on by themselves.
  Measured on the previous image: with `PDCP_API_KEY` and `ENABLE_CLOUD_UPLOAD` set, nuclei
  uploaded to api.projectdiscovery.io, and a repository's npm `postinstall` and pytest
  `conftest.py` each saw all 13 sentinel secrets set for the worker. A tool now gets only
  `PATH`, `LANG`, `LANGUAGE`, `LC_*`, `TZ`, the image's own tool settings, its run home,
  `CODEHARDENER_RUN_TAG`, and the variables its adapter names for it. Proxy variables pass
  only with `CODEHARDENER_TOOL_PROXY=1`. The worker's secrets, `PDCP_*` and
  `ENABLE_CLOUD_UPLOAD` are dropped even when an adapter names one. The docker CLI calls
  (the runtime probe and the stale-container reaper) and trivy's and grype's image scans
  get the worker's `DOCKER_HOST`, `DOCKER_CONFIG` and the other docker client settings. The
  reaper's `docker inspect`/`docker kill` had the worker's whole environment. `git log`
  and `git clean` after a clone get the clone's pass-through list. A source check in the
  tests fails on any spawn that passes no environment, or that spreads `process.env`.
- **The scanner user owned the worker's own code and tools (security).** `/app` (compiled
  worker, `node_modules`, ZAP, PMD) and `/usr/local/bin/lychee`/`typos` were owned by uid
  1001, the user that runs repository code. The release tarballs of lychee and typos
  carried that uid, and so did their docs and licences, unpacked into `/app`. Root now owns
  everything except `/scan-target`, `/scan-results`, `/app/scan-results` and `/app/keys`, and
  both final stages fail the build otherwise. The scanner user's home is root-owned and
  read-only.
- **Vulnerability databases are baked read-only.** trivy's (both images) and grype's
  (extended) databases move to `/opt/codehardener-db`, root-owned. trivy reads its database
  through a link in the run's home and runs with `--skip-db-update`; its evidence names the
  database's build date. grype gets `GRYPE_DB_CACHE_DIR`, with `GRYPE_DB_AUTO_UPDATE=false`.
  grype's 5-day age check stays on, so the extended image must be rebuilt at least every 5
  days or grype fails loudly. Measured with no network on a small fixture: trivy 38 and
  grype 15 findings. The previous images' grype also gave 15; their trivy failed
  (`Unexpected end of JSON input`), because its database was a day old and it tried to
  update it.
- **eslint-security's generated config is per run.** It was a fixed
  `/tmp/eslint-security-config.json`, written by `echo >` and read by eslint, which loads the
  plugins a config names. It is now in a private per-run directory, created with `wx` and
  removed afterwards.
- **semgrep's version check is off.** This applies in the opengrep scanner
  (`SEMGREP_ENABLE_VERSION_CHECK=0`) and in the image HEALTHCHECK, which also runs semgrep in
  a temporary home now, because semgrep creates `~/.semgrep` at startup. With an empty home
  semgrep checks for a newer version on every start. Measured with no network
  (`semgrep --version`, empty home): 117 s; with the check off: 1 s. The registry rule packs are still fetched at scan time.
- **Every run is swept, repeatedly.** The tag sweep used to run only when a run was killed,
  and made one pass. It now runs when any run ends and repeats until a pass finds no new
  tagged process, up to 20 passes (`SWEEP_MAX_PASSES`). Measured in the image: a setsid
  process that went on starting 400 setsid sleepers after its run had returned left 0
  survivors (previous image: 401). The setsid leftovers of a run that exits 0, of one that
  exits 3, and of an `execArgv` run are gone (previous image: 1 each). Of two concurrent
  runs, the one that ends first leaves the other's process alone; that process goes when
  its own run ends. No adapter starts a daemon through these helpers (ZAP's is spawned
  directly, untagged). Not found, as before: a process that clears its environment, and one
  that makes itself non-dumpable (`/proc/<pid>/environ` is then unreadable, `EACCES`).
- **The kube-linter event-loop tests measure CPU time, not wall time.** Under CI load the
  wall-clock gap between two timer turns reached 114 ms on an unchanged file (it counts time
  the process was not scheduled). The probe now takes the thread CPU time used between turns
  (`process.threadCpuUsage()`), still under 100 ms. A mutant that removes the scan's yield
  still fails it.
- **follow-redirects 1.16.2 and joi 17.13.9 in the scanner tools (security).** Two HIGH
  advisories were published against the versions in `backend/scanner-tools`
  (CVE-2026-116689, follow-redirects 1.16.1; CVE-2026-118772, joi 17.13.7), and the image's
  release check failed on them. Both are now overrides, and the lockfile changes only those
  two entries. Both fixes are under 14 days old, a recorded exception to the cooldown, so
  that the default image ships no fixable HIGH. The same trivy database adds 5 node-forge
  1.4.0 advisories (newman, extended image only). Their fix, 1.4.1, is also under 14 days
  old, so they are listed as time-gated in `docs/SECURITY-ACCEPTED-RISK.md` (33 rows, was
  28).
- **Measured in the egress catcher** on the new image. With nuclei's config planted
  (`include-templates:`, `workflows:` or `proxy:`, as shipped and with a writable worker
  home), in `XDG_CONFIG_HOME`, or with `PDCP_API_KEY` and `ENABLE_CLOUD_UPLOAD` set, a
  default nuclei scan sent 0 packets to any other host. The previous image sent 4, 4, 4,
  11,852 (the whole scan via the proxy) and 14 (to api.projectdiscovery.io). The jest
  `postinstall` plant followed by a default nuclei scan: the plant went into the run's own
  home, and nuclei sent nothing to another host. The jest adapter's own `npm install`
  traffic to registry.npmjs.org is unchanged. The pinned store against an IP and a hostname
  target: 0. Not covered: report paths under the shared `/tmp` named by timestamp; the
  repository's own config files, which apply to its own scan; and `/app/keys`, where the
  worker creates its attestation key when `SIGNING_KEYS_DIR` is unset, readable by the
  scanner user. **Correction (2026-11-01):** the plant above came from a process that ended
  with its run. A process the repository's code started that outlived the sweep (one that
  cleared its environment, made itself non-dumpable, or hopped pids) wrote nuclei's config
  into the *next* run's home, and the next default nuclei scan connected to www.rdap.net.
  See the next section: such code no longer runs by default.

### Scans run one at a time; docker-compose.yml no longer publishes the n8n or DefectDojo credentials; an empty JWT_SECRET is refused; the CI integrations start a scan (2026-11-05)
- **Concurrent scans shared one checkout (data integrity).** Every scan checks out into the
  single `/scan-target` (`pipeline.ts` `SCAN_TARGET`, and the scanner adapters), while the scan
  worker ran BullMQ `concurrency: 5`. Two overlapping scans emptied and re-cloned that directory
  under each other: one failed "Failed to clone ... (branch X)" (git refuses a non-empty
  destination), or the other could score another repository's files. The whole job now runs
  under a process-wide lock (`backend/src/services/queue/scan-target-lock.ts`), and the worker
  takes one job at a time (`concurrency: 1`, `scan.queue.ts`).
  `scan.queue.shared-checkout.test.ts` runs the real job processor on two and three jobs at once
  against real git repositories, each with its own marker file: before the fix the second clone
  failed, every run; now each job completes and sees exactly its own files, and a job whose clone
  fails releases the directory for the next.
- **Upgrade note (throughput).** Scans queue and run one after another: N scans submitted
  together take about N times as long as one before the last finishes. Each scan still runs its
  tools in parallel (`SCANNER_MAX_CONCURRENT`, default 5). Run one scanner container per
  `scan_targets` volume (no `docker compose up --scale scanner=N`): the lock does not reach
  across containers. README, "Scans run one at a time".
- **`docker-compose.yml` no longer publishes the n8n and DefectDojo credentials (security).** The
  n8n login password (`N8N_PASSWORD`, used by the `n8n` and `init` services) and DefectDojo's
  `DD_SECRET_KEY` and `DD_AES_KEY` (passed as `DD_CREDENTIAL_AES_256_KEY`) defaulted to values
  published in this repository, and nothing refused them. They are now required
  (`${VAR:?...}`): `docker compose` does not start without them. `.env.example` ships them empty
  under the names compose reads (it had `N8N_BASIC_AUTH_PASSWORD` and `DD_CREDENTIAL_AES_256_KEY`,
  which compose never read, so a copied template ran on the defaults), and the Makefile's
  `workflows-import` no longer falls back to a published password. `compose-render.test.ts`
  checks each refusal and that the supplied value is what each service receives;
  `env.placeholders.test.ts` checks that no other credential has a published default in the core
  compose files or the templates. `scripts/init-n8n.sh` no longer falls back to a published
  password either: run outside `docker-compose.yml` without `N8N_PASSWORD`, it stops with
  "Set N8N_PASSWORD in .env". Not covered: `docker-compose.extended.yml`'s own tool containers
  (SonarQube, the Pact broker, DefectDojo).
- **Upgrade note (required variables).** Add `N8N_PASSWORD`, `DD_SECRET_KEY` and `DD_AES_KEY` to
  `.env` before the next `docker compose up`, the last two even if you never enable the
  `defectdojo` profile (Compose interpolates every service). If you ran the `defectdojo` profile
  on the old defaults, DefectDojo encrypted the credentials it stores with the old
  `DD_CREDENTIAL_AES_256_KEY`: set `DD_AES_KEY` to the value it had (the 0.2.0 2026-10-29
  `docker-compose.yml`) and rotate it with DefectDojo's own procedure, or those credentials can no
  longer be decrypted.
- **Production refuses an empty `JWT_SECRET` (security).** zod applies `JWT_SECRET`'s default only
  when the variable is unset, so `JWT_SECRET=` reached the signer as the empty string and every
  token was signed with it. With `NODE_ENV=production` the backend (and the scanner) now exits 1
  when `JWT_SECRET` is empty or only whitespace (`jwtSecretIsBlank`, `backend/src/config/env.ts`).
  There is still no length check, so any non-blank secret starts; development and test are
  unchanged (`env.empty-secret.test.ts`). Upgrade note: a production deployment that set
  `JWT_SECRET=` must set a real secret.
- **The Node SDK's `list()` calls throw on an error (bug).** `requestPaginated`
  (`projects.list`, `scans.list`, `findings.list`) never checked the status, so a wrong or
  revoked key returned the 401/403 error body as if it were a page. It now throws `ApiError`
  (name `CodeHardenerApiError`, with the status) like the single-object calls; an error body
  that is not JSON keeps the status, and the message is the backend's `error.message`
  (`sdks/node/test/list-errors.test.js`).
- **The CI integrations send `projectId` (bug).** The GitHub Action, the GitLab template and the
  Netlify, Vercel and Replit stubs POSTed `/api/v1/scans` without `projectId`, which the backend
  requires, so every one got 422 and no scan started. Each now requires the project id and sends
  it: the Action's `project-id` input (required, checked to be a UUID before any request; GitHub
  does not enforce `required`), the GitLab `CODEHARDENER_PROJECT_ID` variable (same check),
  Netlify's `projectId` input or `CODEHARDENER_PROJECT_ID`, Vercel's `CODEHARDENER_PROJECT_ID` (or
  `options.projectId`), and Replit's `context.projectId`. `integrations-auth-header.test.ts` now
  answers `POST /api/v1/scans` with the real `createScan` controller (its own validation; the
  database is a fake that knows one project): a body without `projectId` answers 422, each
  integration's request is accepted (201), and each refuses to start without a project id.
  Upgrade note: set the project id in each integration you use.
- **Test prerequisite.** `integrations-auth-header.test.ts` runs the Action's and the GitLab
  template's shell scripts, which call `jq`. Without `bash`, `sh`, `curl` or `jq` on PATH (the
  `node:22-bookworm` image has no `jq`) those runs are skipped with a banner naming what is
  missing, and the rest of the file runs; `INTEGRATIONS_SHELL_REQUIRED=1` makes that a failure.
- **dalfox is back in the default scanner image (security).** It moved to `scanner-extended`
  on 2026-10-29 because it linked `github.com/labstack/echo/v4` 4.15.3 (1 CRITICAL, 4 HIGH). The
  `gotools` floor is now `v4.16.1` (`backend/scanner-go-tools/floors.txt`; published
  2026-10-22T16:32Z, built after the 14-day cooldown ended on 2026-11-05), and the default stage
  copies and self-tests dalfox again. image-risk (trivy 0.69.1, DB 2026-11-05T13:09Z): the
  default image passes with dalfox (0 findings), and the extended image drops from 29 rows to
  24, exactly the 5 echo/v4 rows (`docs/SECURITY-ACCEPTED-RISK.md`). The dalfox scanner no
  longer skips with `tool_not_installed` on the default image. The 19 profiles are unchanged:
  7 run fully on the default image, as before (the 12 others still gap on other tools).
- **Development dependencies (lockfiles only).** `backend`, `dashboard` and `cli` took the
  non-major fixes for their development-only advisories with
  `npm update <packages> --package-lock-only --before=2026-10-22` (the 14-day cooldown; every
  changed version was published on or before 2026-10-21): `@grpc/grpc-js` 1.14.4 → 1.14.6,
  `brace-expansion` 2.1.4 → 2.1.7, `source-map-js` 1.2.1 → 1.2.2, `undici` 8.9.0 / 8.10.0 →
  8.12.3, `vite` 8.1.5 / 8.2.1 → 8.3.5 and 7.3.6 → 7.3.7, and what they pull (rolldown 1.2.15,
  postcss 8.5.31, picomatch 4.0.7, nanoid 3.3.20). No `package.json` changed. `npm audit`:
  backend 5 high → 0, dashboard 2 high → 0; `--omit=dev` 0 high in all three. The cli keeps 2
  critical in its test runner (tinypool via vitest 3.2.7), fixed only by the vitest 5.1.0 major,
  eligible on 2026-11-16: accepted as development-only, SECURITY.md §10.3.

### The SDKs authenticate with API keys; production refuses the backend's published placeholder credentials; SECURITY.md §11.1 and §12 say what is done (2026-11-04)
- **The Node, Python and Go SDKs send API keys as `Authorization: ApiKey <key>` (bug).** They
  sent `Bearer <key>`. The backend reads `Bearer` as a JWT: verification fails and the answer is
  401 "Authentication failed" without the key ever being looked up
  (`backend/src/middleware/auth.api-key-bearer.test.ts`), so no SDK call could authenticate
  (`sdks/node/src/index.ts` `request` and `requestPaginated`, `sdks/python/codehardener/client.py`,
  `sdks/go/codehardener.go`). Each SDK now has a test that runs a local HTTP server and checks
  the header on every request it makes (`sdks/node/test/auth-header.test.js`, run by the new
  `npm test`; `sdks/python/tests/test_auth_header.py`; `sdks/go/auth_header_test.go`). The Node
  SDK gains `typescript` as a development dependency, so `npm run build` (docs/INSTALL.md) works
  without a global `tsc`; it still has no runtime dependency. The usage comments name the real
  key prefix, `ah_`.
- **The GitHub Action, the GitLab CI template and the Netlify, Vercel and Replit stubs send API
  keys as `Authorization: ApiKey <key>` (bug, 2026-11-05).** They sent `Bearer <key>` (14 request
  lines in `integrations/github-action/action.yml`, `integrations/platform-stubs/gitlab-ci.yml`,
  `netlify.ts`, `vercel.ts`, `replit.ts`, `scan-verdict.ts`), so every request answered 401 and the
  Action and the GitLab job failed at "could not start scan". `backend/src/integrations-auth-header.test.ts`
  runs the Action's two request steps and the GitLab script under bash/sh against a local server
  that answers like the backend, and calls the three stubs' entry points; every request must carry
  `ApiKey <key>`. Each file now states the scheme and the key permissions it needs (scans:write,
  scans:read; the Action and the GitLab template also reports:read).
- **The backend's published placeholder credentials are refused at a production start (security).**
  `env.ts` refused only its own two defaults. An operator who copied `.env.example` or
  `backend/.env.example` got a different `JWT_SECRET`, published in this repository, and the
  backend started with it; the database password placeholders were never checked. With
  `NODE_ENV=production` the backend (and the scanner, which shares `env.ts`) now exits with
  status 1, naming the variable but not the value, when any of these holds a value from
  `PUBLISHED_PLACEHOLDERS` (`backend/src/config/env.ts`): `JWT_SECRET` (3 values: the env.ts and
  `docker-compose.yml` default and both templates' values), `INTERNAL_API_KEY` (1), and the
  database password (2: the env.ts default `codehardener_dev`, also `backend/.env.example`'s and
  formerly `docker-compose.yml`'s, and `.env.example`'s value). The database password is checked
  where it is used: inside `DATABASE_URL` when that is set, otherwise `DB_PASSWORD` when it is
  set; an unset `DB_PASSWORD` is not refused (no shipped deployment leaves it unset, and the
  scanner image runs single scans without a database). Exact values only: no length or strength
  rule was added, so any other value still starts. Development and test are unchanged.
  `backend/src/config/env.placeholders.test.ts` checks each value in production and in
  development/test, and reads both templates, the compose files and env.ts so a new placeholder
  cannot ship without being refused. `docker-compose.yml` now requires `DB_PASSWORD`
  (`${DB_PASSWORD:?...}`, six places) instead of defaulting it to `codehardener_dev`, so Postgres
  is never initialised with a password the backend then refuses. (Correction, 2026-11-05: this
  covers the backend's own three credentials only. The n8n login password and the DefectDojo
  `DD_SECRET_KEY` / `DD_CREDENTIAL_AES_256_KEY` kept published defaults in `docker-compose.yml`
  and `.env.example`, which nothing refused; the 2026-11-05 entry removes those defaults.
  `docker-compose.extended.yml`'s tool credentials are not covered.)
- **The unused `requireScope` middleware is removed** (`backend/src/middleware/auth.ts`). No route
  used it; the permission map (`api-key-permissions.ts`) enforces API-key permissions. Its `*`
  wildcard granted every scope.
- **Documentation (correction).** SECURITY.md §11.1 no longer claims audit logging (`audit_log`
  is never written), RBAC (team roles govern team membership and SSO configuration only) or a
  password policy beyond 8 characters; each control says what the code does or "Not
  implemented". §12's checklist now marks what is done (bcrypt cost 12, rate limiting, the CORS
  allow-list, API-key hashing and rotation) and says what is partial. §13.2 and §2.1 list the new
  refusals. docs/ADMIN-GUIDE.md, docs/ADMINISTRATOR.md and docs/INSTALL.md no longer say the
  database password must be 16 characters (nothing checks it), and the ADMIN-GUIDE quick start
  also replaces `POSTGRES_PASSWORD`, `INTERNAL_API_KEY` and `N8N_API_KEY`, without which the
  backend did not start or the compose file did not render. docs/API-REFERENCE.md and
  docs/INSTALL.md say the SDKs use the `ApiKey` scheme.

#### Upgrade notes (operators)
- **SDK users:** upgrade the SDK. With an older SDK every API-key call was a 401, so nothing that
  works today changes. Code that called the API directly with `Bearer <api key>` gets the same 401
  as before; send `ApiKey <key>`. The same holds for a pipeline that pins an older copy of the
  GitHub Action or the GitLab template: take the new one.
- **Placeholder credentials:** before upgrading a deployment that runs with
  `NODE_ENV=production` (both compose files do), make sure `JWT_SECRET`, `INTERNAL_API_KEY` and the
  database password are not the template values, or the backend and scanner will not start
  (`[FATAL] <NAME> still set to a published placeholder`). Changing `JWT_SECRET` signs everyone
  out. Changing the database password of an existing database needs the role changed too (for
  example `ALTER ROLE codehardener PASSWORD '...'` in `psql`), then `DB_PASSWORD` in `.env`, then a
  restart: Postgres keeps the password it was initialised with.
- **`docker-compose.yml` needs `DB_PASSWORD`:** it no longer defaults to `codehardener_dev`. A
  stack that relied on the default must set `DB_PASSWORD` (to the database's current password
  if it is not the placeholder, otherwise change it as above) or `docker compose` refuses to
  render the file.

### No header login by default; API-key permissions enforced; rate limits count the client; API-key, registry-credential, webhook-retry and compliance handlers work on the shipped schema (2026-11-04)
- **The `X-User-Id` header no longer logs anyone in by default (security).** `authenticate`
  accepted any `X-User-Id` header as a login, creating the user on first use, whenever
  `NODE_ENV=development`, and `docker-compose.yml` ran the backend with
  `NODE_ENV=development`: anyone who could reach port 4000 could act as any user. The header
  login now needs its own opt-in, `CODEHARDENER_DEV_HEADER_AUTH=1` (exactly `1`), is off by
  default, is never honoured with `NODE_ENV=production`, and a production backend started with
  the flag exits with status 1 (`backend/src/config/env.ts`, `devHeaderAuthAllowed`;
  `backend/src/middleware/auth.ts`). Both compose files now run the backend with
  `NODE_ENV=production` (`docker-compose.yml` was `development`). That also changes, for the
  dev compose: unexpected errors return "Internal server error" instead of their message; the
  CORS check accepts only `CORS_ORIGIN`, not every loopback origin; the GitHub repository
  SSRF check refuses `http://` URLs; logs are JSON lines instead of pino-pretty; and the
  backend refuses the published placeholder `JWT_SECRET` / `INTERNAL_API_KEY` (the scanner
  already did, and the file does not render without `JWT_SECRET` and `INTERNAL_API_KEY`). The
  dashboard's dev mode is now `NEXT_PUBLIC_DEV_MODE=true` only: at `localhost` it used to send
  the header instead of the signed-in user's token on every request, and delete the token on
  the home page (`dashboard/src/lib/api.ts`, `app/page.tsx`, `components/Header.tsx`).
- **API-key permissions are enforced, fail-closed (security: privilege escalation).** A key's
  permissions were stored and never checked (`requireScope` had no caller), so a `scans:read`
  key could do anything its user could, including create keys with any permission. A request
  authenticated by an API key now reaches only the 54 routes mapped to a permission
  (`backend/src/middleware/api-key-permissions.ts`; table in docs/API-REFERENCE.md), and only
  if the key holds it; every other route answers 403, whatever the key holds: all `/api-keys`
  routes (a key can never mint, widen, regenerate or delete keys), auth, team, billing, SSO,
  GDPR, integrations, GitHub, registry credentials, notifications, dashboard, tools, prompts,
  tests, test-generator, suppressions, MCP (`/mcp` and `/api/v1/mcp`),
  `POST /scans/recalculate-scores` and badge changes. `admin` and `attestations:delete` grant
  no route. The permission names are the existing ones. JWT sessions are unchanged.
- **Rate limits count the client (security).** The general limiter exempted every address
  containing `172.` or `192.168.` (so `10.172.0.9`, `::ffff:203.0.172.5` and every client
  arriving through Docker's networks); it now exempts only `127.0.0.1`, `::1`,
  `::ffff:127.0.0.1` and the health paths (`backend/src/middleware/rateLimiter.ts`). New
  `TRUST_PROXY` (Express `trust proxy`): `0` (default, `docker-compose.yml`: clients reach the
  published port directly), a hop count (`docker-compose.prod.yml`: `1`, your reverse proxy: TLS
  termination, one trusted hop), or the proxy's addresses / CIDR ranges; `true` and
  anything else refuse to start (`backend/src/config/trust-proxy.ts`). Behind a trusted proxy
  the counted address is the one the proxy reports, and a client-written `X-Forwarded-For`
  does not change it. Failed API-key attempts (one argon2id verification per stored key
  sharing the presented prefix) are counted by the general limiter; after the limit the
  lookup no longer runs. `RATE_LIMIT_MAX_REQUESTS` is now passed through by
  `docker-compose.yml`.
- **API keys work on a real database (bug, crash).** On the shipped schema, creating a key
  failed (`permissions` is JSONB and the controller passed a JavaScript array, which
  node-postgres sends as a PostgreSQL array literal: "invalid input syntax for type json"),
  and `GET /api-keys/:id`, `PATCH /api-keys/:id` and `POST /api-keys/:id/regenerate` used
  `api_keys.updated_at`, which no schema created: all four returned 500. The controller now
  sends JSON, and migration `028_api_keys_updated_at.sql` (plus `postgres/init.sql` for fresh
  installs) adds the column (existing rows get their `created_at`) and its trigger,
  idempotently. The FU22 note "Known issue: API-key rotation and PATCH fail" no longer applies.
- **Other handlers that failed on a fresh install (bug, crash).** Every static SQL statement in
  `backend/src` was prepared against a database built exactly as `docker-compose.yml` builds
  it, and every column reference checked against it. Fixed: `POST /registry-credentials`
  (`registry_credentials.name` was `NOT NULL` without a default and the API supplies none;
  migration `029_registry_credentials_name_optional.sql` + `init.sql`); webhook delivery retry
  (`webhook_deliveries.event_type` → `event`, `backend/src/services/queue/webhook.queue.ts`);
  compliance reports (`attestations.signed_at` → `created_at`, and the scan and attestation
  timestamps, which `db.execute` returns as strings, are parsed instead of calling
  `toISOString()` on them, `backend/src/services/reports/compliance-generator.ts`).
- **The seven migrations that fail on a fresh install are documented, not changed.** 003, 007,
  010, 013, 015, 017 and 018 (and 010b on every re-run) fail on their first statement whose
  effect `postgres/init.sql` already has; re-running them past the error adds nothing init.sql
  lacks. `scripts/init-all.sh` lists them and why, and its error line no longer says every
  object of a failed file is absent (only the statements after the error did not run).
- **The dashboard can create API keys (bug).** `apiKeysApi.create` sent no `permissions`
  (backend: 400) and `list` returned the backend's `{ data, pagination }` where the page
  expects an array; the create form now offers the permissions (preselected: `projects:read`,
  `scans:read`, `scans:write`, `findings:read`) and the key prefix column shows the prefix.
- **The CLI sends API keys as `Authorization: ApiKey <key>` (bug).** It sent `Bearer`, which
  the backend reads as a JWT, so every keyed CLI call was a 401 (`cli/src/api.ts`).
- **Documentation (correction).** SECURITY.md §2 agrees with the above; §3.3 (no app roles,
  row-level security not in effect), §4.1 (error handling and SQL lines), §4.2 (CSRF: no
  cookies; tokens are in `localStorage`), §6.1-6.3 (8-character passwords, HS256 without
  issuer/audience, 15-minute access tokens, no lockout, reset, email verification or logout
  invalidation), §7.1 (the real key format, argon2id, permissions), §7.2 (the configured
  limits), §8.1 (retention as implemented), §8.2 (argon2id; TLS is the deployment's) and §13.2
  (the startup checks that exist) now describe the code. docs/ADMIN-GUIDE.md,
  docs/ADMINISTRATOR.md and docs/INSTALL.md no longer say `JWT_SECRET` must be 32 characters
  (nothing checks it; use 32+ random characters), and the ADMIN-GUIDE quick start's two `sed`
  lines, which matched no placeholder in `.env.example` and so left the template's
  `JWT_SECRET` (which nothing refuses) in place, now replace the whole line.
  docs/HOW-TO-USE.md uses API keys instead of `X-User-Id`.

#### Upgrade notes (operators)
- **Header login:** a deployment or script that relied on `X-User-Id` (the dashboard at
  `localhost`, `test-pipeline.sh`, the CLI without `--api-key`) now gets 401. Sign in, or use an
  API key. For local development only: run the backend outside production with
  `CODEHARDENER_DEV_HEADER_AUTH=1` (and build the dashboard with `NEXT_PUBLIC_DEV_MODE=true`).
  Do not set the flag with `NODE_ENV=production`: the backend will not start.
- **Rebuild the dashboard image** for the dev-mode, create-key and list fixes
  (`NEXT_PUBLIC_*` are build-time).
- **API keys:** a key used on a route its permissions do not cover now gets 403 (it got through
  before). Grant the permission (`PATCH /api/v1/api-keys/:id` with `permissions` from a
  signed-in session) or use a JWT. Nothing that used a key with MCP, team, billing, GDPR,
  integrations or key management can keep doing so. (Keys could not authenticate at all
  before 3ca28f5, so no integration predating it depended on this.)
- **Rate limits:** Docker-network and other private addresses are now counted. With
  `docker-compose.yml`, clients reaching the published port can all arrive from one gateway
  address (Docker Desktop: `192.168.65.1`) and then share one budget: raise
  `RATE_LIMIT_MAX_REQUESTS` in `.env` if several local users or tools share the backend. Behind
  a reverse proxy, set `TRUST_PROXY` to its hop count or address (`docker-compose.prod.yml`
  defaults to `1`); leave it `0` if nothing proxies, or a client could choose its own address.
- **Migrations:** `scripts/init-all.sh` (the compose `init` service) applies 028 and 029 on the
  next start; both are idempotent. The seven expected failures of 002-018 are listed in that
  script.

### API keys authenticate; SECURITY.md §2 says what the code does (2026-11-04)
- **No API key could authenticate (security, bug).** Keys were stored with a 10-character
  `key_prefix` (`createApiKey`, `regenerateApiKey`) and looked up by their first 8 characters
  with exact equality, so the lookup never returned a row; and the middleware compared the
  key with `bcrypt.compare` while keys are hashed with argon2id, so a found row could never
  have matched either. `backend/src/services/api-key.ts` is now the one definition of the
  key format, the prefix (`API_KEY_PREFIX_LENGTH` = 10, the column width in
  `postgres/init.sql`), the argon2id hash and its verification (`argon2.verify`; a stored hash
  that is not argon2 is a non-match, never an exception). Create, regenerate and the
  middleware use it. Unchanged: several keys may share a prefix and each is verified; revoked
  (`is_active = false`) and expired keys are filtered in the query; every failure is a 401
  "Invalid API key"; no key or hash is logged. The ApiKey branch of the middleware had no test
  (the one `ApiKey` header in `auth.test.ts` goes to `optionalAuth`, which ignores it). The new
  `auth.api-key.test.ts` (9 tests) issues keys with the controller's own code and presents
  them to the middleware, faking only the database: on the previous release 6 of the 9 fail.
  11 mutants of this path (the lookup prefix back to 8, a different stored prefix, bcrypt
  instead of argon2, the `is_active` or `expires_at` filter dropped, only the first row
  checked, the verification result ignored, the shared length changed, a malformed hash
  throwing, regenerate keeping the old prefix, the key logged) are each killed by it.
  Existing rows: every key the product has issued since its first release has a
  10-character prefix and an argon2id hash, and no seed or migration writes `api_keys`; a
  hand-inserted row with an 8-character prefix or a bcrypt hash fails closed (401). No
  migration.
- **Known issue, not fixed in this release: API-key rotation and `PATCH` fail.**
  `POST /api/v1/api-keys/:id/regenerate` and `PATCH /api/v1/api-keys/:id` write
  `api_keys.updated_at`, which `postgres/init.sql` does not create; against the shipped schema
  both statements fail with `column "updated_at" of relation "api_keys" does not exist`, so
  the requests return 500. Deleting a key (what the dashboard's Revoke does) works.
- **SECURITY.md §2 (STRIDE) rewritten against the code (correction).** Every Mitigation cell
  and "Controls Implemented" line now states what this release does; controls it claimed and
  the code does not have are listed under "Not implemented" in each subsection: account
  lockout; `Secure; HttpOnly; SameSite` cookies (no cookie is set; the dashboard keeps its
  tokens in `localStorage`); API-key rotation on the shipped schema; transactions for all
  writes; audit logging and an immutable audit table (`audit_log` is never written); SHA-256
  checksums of uploads; user ids in the request log; per-use API-key logging; row-level
  security in effect (the policies of migration 010b exist with `FORCE`, but the backend's
  role in `docker-compose.yml` is the database superuser, which bypasses them, and no request
  sets `app.user_id`); deleting uploaded code within 24 hours (the clone stays until the next
  scan of a project with a repository URL); redaction of every finding; generic messages for
  application errors; a 50 MB upload limit (the backend's is 10 MB); 10 scans per hour (the
  limit is 10 per minute); queue depth limits; a 500 MB zip limit; Sigstore signing. Corrected
  numbers: access tokens expire after 15 minutes by default, not 1 hour; the per-scanner
  timeout is 12 minutes by default and in `docker-compose.yml`, 5 minutes in
  `docker-compose.prod.yml`. Attestations are signed with the local Ed25519 key: cosign is
  tried first and does not succeed in the shipped images (measured: the backend image has no
  `cosign`; the scanner image's `cosign` v3.1.3 rejects the arguments, "must specify --bundle
  with --new-bundle-format"). The SQL-injection line now says where SQL text is built in code
  (three handlers' WHERE/SET clauses from fixed fragments, one `sql.raw` severity list from a
  fixed list); the admin line, that team roles exist and how they are checked.
- **The same claims elsewhere (correction).** `docs/API-REFERENCE.md`: the API-key header is
  `Authorization: ApiKey ah_...` (not `X-API-Key: vs_live_...`), the example keys and prefixes
  have the real format, the rate-limit table and headers are the configured ones, and
  `PATCH /api-keys/:id` carries the known issue above. `docs/ADMIN-GUIDE.md`: the rate-limit
  table, the JWT variables (`JWT_ACCESS_EXPIRES_IN`, default 15m; refresh 7d), the revoke SQL
  (`is_active = false`; there is no `revoked` column) and the troubleshooting step that said to
  clear cookies. `docs/deployment.md` and `docs/ADMINISTRATOR.md`: the JWT variables.
  `docs/architecture.md`: `audit_log` is not written, `SCANNER_TIMEOUT_MS` defaults to 720000,
  and attestations are signed with Ed25519. `README.md`, `docs/HOW-TO-USE.md`,
  `docs/mcp-tools.md` and the dashboard's unsigned-attestation message no longer call the
  attestation a Sigstore one or tell the operator to configure cosign.

### The scanner's .NET runtime is 8.0.33; SECURITY.md says what protects the scan target (2026-11-04)
- **.NET runtime 8.0.32 → 8.0.33 (security, cooldown exception).** The trivy DB of
  2026-11-03T19:16Z added HIGH GHSA-p3jp-9v83-76w9 (`Microsoft.NETCore.App.Runtime` 8.0.32,
  fixed in 8.0.33), and image-risk failed on the default scanner image (exit 1, 1 blocking
  finding; the extended image had 30 rows). 8.0.33 was released 2026-10-25, inside the
  14-day cooldown. It ships now as a deliberate, recorded exception
  (`docs/SECURITY-ACCEPTED-RISK.md`): the default image must not ship a fixable HIGH. Both
  SHA-512 pins are Microsoft's published `hash` values for the musl x64 and arm64 tarballs,
  recomputed over the downloads on 2026-11-04 (both match). Measured on the two rebuilt
  scanner images with the trivy DB of 2026-11-04T13:16Z: the default image passes image-risk
  (exit 0, 0 blocking, 0 accepted); scanner-extended exits 1 with 29 rows (1 CRITICAL,
  28 HIGH), the same 29 the accepted-risk document lists; backend and dashboard, not
  rebuilt, exit 0. On the rebuilt images, by default: 0 repository-code markers on both (the
  opt-in control fires on 8 and 11 of 34 fixtures), 0 markers and 0 off-target packets from
  nuclei in the default egress series, the same adapter egress as listed in the README, and
  the same container facts as the previous scanner image (user `scanner`, uid 1001;
  entrypoint `/sbin/tini -s --`; `CapEff` 0; the same writable directories).
- **SECURITY.md §2.2, code modification during a scan (correction).** The mitigation given
  was "Read-only mounts, checksums". Neither exists: `/scan-target` is a read-write volume
  in both compose files, owned and writable by the scanner user, which clones the target
  into it, and no code checksums the target's files (the attestation digest covers the
  findings and the score). The cell now says that, and names what is recorded: the commit
  sha that was checked out.

### libyear's npm leg is opt-in; the documentation says what the shipped compose files apply (2026-11-03)
- **libyear's npm leg misread dependency specs and linked `/app` (security, bug).** Three
  independent checks in a row found a spec the leg misread. Measured on the previous scanner
  image with the real adapter: `git@host:path`, a hidden directory, an `npm:x@file:` alias
  and a relative path out of the directory each gave "0 packages checked" and
  `success: true` (with and without network, with and without the opt-in), and a
  repository `package-lock.json` with `link` entries made npm link `/app` and
  `/app/node_modules/express` into the private `node_modules` and copy `/app/package.json`'s
  contents into the private lockfile, in default mode. The leg now runs **only with
  `CODEHARDENER_RUN_REPO_CODE=1`**; without it, no npm process starts and no private
  directory is made, and the result is the `repo_code_not_opted_in` skip naming the npm leg
  and the variable (a target with Python manifests too names both legs). With the opt-in:
  specs are classified default-deny (a semver version, range or dist-tag, or
  `npm:<name>@<version, range or tag>`); npm's directory holds one `package.json` written
  from the registry dependencies only and never the repository's `package-lock.json` or
  `npm-shrinkwrap.json`; a registry dependency counts as checked only when npm installed it
  (`npm outdated` prints `{}` with exit 0 for a dependency the registry does not have, and
  keys an alias `<alias>:<target>@<range>`: both were measured, and both had been counted);
  everything not checked, also when the leg fails or throws, is named
  (`analysis_incomplete`). Measured on this release's scanner image, the same nine fixtures,
  no network and Docker's bridge network: by default 9 of 9 `repo_code_not_opted_in`, no
  npm process, no private directory; with the opt-in 9 of 9 `analysis_incomplete` naming
  what was not checked, no link resolving outside the private directory, no repository
  lockfile in it, no repository code run; with the registry, `lodash` plus an
  `npm:express@^4` alias gave "2 packages checked, 1 outdated" and the `link` lockfile
  fixture (whose other dependency is not published) "0 packages checked" with both named.
  The spawn chokepoint refuses libyear's npm without the opt-in and checks its
  neutralisation with it.
- **Documentation: what the shipped compose files apply (correction).** SECURITY.md §3.1's
  diagram labelled the scanners "(no net)", and §3.2's block, §12's checklist and §13.1,
  §13.3 and §13.4 showed `cap_drop`, `read_only`, `no-new-privileges`, an `internal`
  network and a tmpfs scan volume as if applied. Measured on this release: none of the four
  compose files sets any of them; the only network any of them defines is `codehardener`, an
  ordinary bridge that is not `internal`, and the scanner image on a bridge network reached registry.npmjs.org. The diagram now says
  "(outbound)", and each of those blocks is labelled "recommended hardening, NOT applied by
  the shipped compose files". The scanner container as measured on this release's images:
  user `scanner` (uid 1001), entrypoint `/sbin/tini -s --`, no effective capabilities
  (`CapEff` 0; the bounding set is Docker's default), Docker's default seccomp filter,
  `NoNewPrivs` 0, `/app` not writable. The pid cap's comment in both compose files said
  2400 was 3.7x the largest five-scan `pids.peak` (654); the largest measured is 705, so it
  now says 3.4x, as the README does. On this release's scanner image, by default, one
  full-profile scan peaked at 142 and five at once at 609.
- **Known limits of the guardrail, listed.** The README now has one line for each class an
  independent check found that needs code already running in the scanner process: a `HOME`
  or `XDG_CONFIG_HOME` redirection, clustered short git flags (`-qc`, `-qu`), `BASH_ENV`
  relative or through `/proc/<pid>/cwd`, `ChildProcess` `_handle.spawn`, built-in prototype
  methods (`Array.prototype`), a `module._compile` file name, a refusal recorded after the
  scan result is written, and `GIT_SEQUENCE_EDITOR` with the other editor and pager
  variables. None is fixed in this release. That check's 10 mutants of these classes, run on
  this release's code: 2 fail a test (a widened `Array.prototype.includes`, a start fired by
  a timer after the scan settled); the 8 that survive are among the listed limits.
- **Mutants.** Each applied alone to a clean clone of this release and run against the full
  backend suite. 13 of our own aimed at the change above (libyear's gate removed, the
  opt-in check bypassed, the spec classifier widened to allow by default, the lockfiles
  copied again, an exception returning success, the not-checked list dropped, a registry
  dependency counted without an installed version, npm's alias key not mapped back, the
  names dropped when `npm outdated` prints nothing, a listed dependency with no installed
  version counted, the private `package.json` keeping the repository's other fields, and
  the chokepoint's two libyear checks removed): 13 of 13 fail a test that does not measure
  time. The earlier suites, re-run on this code: 27 of 27, 22 of 22, 5 of 7 (the same two
  listed survivors) and 18 of 18.

### The chokepoint is a guardrail; front matter is data; every refusal is reported; libyear counts what it cannot check (2026-11-03)
- **gray-matter ran `---js` front matter (security, bug).** The prompt parser passed a
  repository's prompt files to gray-matter with its default engines, and gray-matter
  evaluates front matter that starts with `---js` or `---javascript` as JavaScript, inside
  the API process. Measured on the previous backend image: a `---js` fixture wrote its
  marker (3 marker lines; 2 more with the chokepoint loaded first, so the lockdown did not stop it). On a source install the YAML engine was also unsafe: the
  repository's patch-package patch turns gray-matter's `safeLoad` into js-yaml 3's `load`,
  whose `!!js/function` tag builds a function that a `toString:` key runs (reproduced with
  node on a source install; the image ships gray-matter unpatched, where the same fixture is
  a parse error). Every gray-matter call now passes `FRONT_MATTER_OPTIONS`: `---js` and
  `---javascript` throw ("front matter in "js" is not parsed: it would run code"), and YAML
  is read with js-yaml 5's `load`, which has no `!!js/*` types. On this release's image the
  same fixtures wrote none: each is a parse error naming the language, with and without the chokepoint loaded. No other parser in `backend/src` evaluates its input
  (the other YAML reads use js-yaml 5, which rejects `!!js/function`).
- **A refusal could leave a scan clean (security, bug).** The pipeline took only the
  refusals recorded under a scanner's own adapter id, so one recorded under a helper's id
  (`file-walk`, ...) or by the lockdown (`(lockdown)`) was never reported, and a scanner
  that caught the error stayed `success: true`. The chokepoint now records each refusal
  with the scan and the scanner that were running (an async-context scope the pipeline
  sets per scanner); the pipeline fails that scanner with the refusal as its `tool_error`,
  applies a refusal recorded after the scanner returned to that scanner's result, and turns
  one recorded in its own steps into a failed `spawn-chokepoint` entry. Measured on this release's scanner image with the shipped pipeline functions: a lockdown refusal that trivy caught made trivy `success: false` with the refusal as its error, and a refusal in a pipeline step added a failed `spawn-chokepoint` entry. On the previous image the same lockdown refusal was never taken and the scan stayed `success: true`.
- **libyear linked `file:` dependencies into its private copy and reported unchecked ones
  as clean (bug).** npm resolved a `file:` path relative to the private copy under `/tmp`, so
  a repository chose what npm linked: measured on the previous scanner image, links in the
  private `node_modules` to `/app` (the application), `/app/node_modules/express` and a
  file in `/app/node_modules`. And `npm outdated` compares only registry specs, so `file:`,
  git and URL dependencies were left out without a word: "0 packages checked",
  `success: true`. libyear now
  writes a private `package.json` with only the registry and URL dependencies (no
  workspaces, no non-registry overrides; the lockfiles are copied only when nothing was
  removed), and reports every dependency it could not check by name, as
  `analysis_incomplete`. Measured on this release's image: `file:/app`, a `file:../..` path to the application's `express`, a `file:` path to a file in `/app/node_modules` and a `github:` dependency are each reported by name as not checked, and no link appears in the private `node_modules`; with the registry reachable, a manifest with one registry package and two such `file:` dependencies gives "1 packages checked" plus the two by name, as a gap.
- **Dependency callers were admitted by a substring of their path (security, bug).** The
  lockdown let a call through when the calling file's path contained
  `/node_modules/stripe/` (or pino's, ...), anywhere. It now requires the file's real path
  to be inside the real path of that package in the application's own `node_modules`.
  Measured on this release's image: a caller under `/tmp/node_modules/stripe/` and a worker from `/tmp/fake/node_modules/pino/` are refused (each wrote a marker on the previous image).
- **Guardrail hardening.** `ChildProcess.prototype.spawn` is guarded by the lockdown
  (admitted only inside the chokepoint's own starts); the declarations, the safe-program
  table and the allowlists are null-prototype objects read with `Object.hasOwn`; loader
  and config variables (`BASH_ENV`, `LD_PRELOAD`, `GIT_CONFIG_GLOBAL`, `GIT_DIR` and git's
  other path variables, ...) are refused when they point at the target, `/tmp`, the OS
  temp directory or another writable directory, and `npm_config_*` is refused; git's
  subcommand options are checked (`rebase -x`, `grep -O`, `difftool`/`mergetool` `-x`/
  `--extcmd`, `--upload-pack`/`--receive-pack` and their abbreviations, `-c` after the
  subcommand); libyear's npm and checkov's default run accept only their adapter's own
  arguments, each at most once (a later `--ignore-scripts=false`, a joined
  `--config-file=` or `--directory=`, a second `-d`). Measured on this release's images, each a start that wrote a repository marker on the previous images (15 markers in all): `new ChildProcess().spawn`, git `rebase -x`, `grep --open-files-in-pager=`, `difftool -x`, `ls-remote --upload-pac=`, a subcommand-level `-c core.sshCommand`, `GIT_CONFIG_GLOBAL` in `/tmp`, an adapter put on `Object.prototype`, `BASH_ENV` in `/tmp`, npm's `--ignore-scripts=false` and `--no-ignore-scripts`, checkov's `--config-file=`, `--directory=` and a second `-d`: all refused, 0 markers. `LD_PRELOAD` and `NODE_OPTIONS` in `/tmp` are refused too (the first started on the previous image).
- **Documentation: the security model (correction).** The README and SECURITY.md said the
  chokepoint was the process boundary ("no other file may start anything") and SECURITY.md
  described a scanner container with no network, all capabilities dropped and a read-only
  root. Neither was true. (This entry corrected SECURITY.md §2.5, §2.6, §3.2 and §4.3;
  §3.1's diagram, §12's checklist and §13 still described it until the entry above.) The boundary is the default-off rule for repository code and the
  scanner container as measured (non-root `scanner` user, tini and `init: true`, 2400
  processes and threads, 2 CPUs, 4 GiB, outbound network, `/app` not writable, no
  `cap_drop`, `no-new-privileges` or read-only root); the chokepoint is a guardrail that
  does not contain code already running in the scanner process, and the README lists its
  known limits, one per class. With `CODEHARDENER_RUN_REPO_CODE=1` there is no guarantee
  between scans. Mutants, each alone on a clean clone against the full backend suite: the independent check's 27 (27 killed), 22 (22) and 7 (5; the two survivors are listed known limits) and 18 of our own (18), every kill by a test that does not measure time; the six run-time cases, run outside the test runner in `node:22` and in the scanner image, were refused in all 12 runs, wrote no marker and were reported as failed scans.

### One spawn chokepoint with a runtime allowlist; libyear's npm leg runs; socket's egress disclosed; corrections (2026-11-03)
- **Every process start goes through one module, checked at run time (security).** The
  previous release's analyzer (`repo-code-classes.test.ts` finding process starts with the
  TypeScript compiler) was escaped by 21 of an independent check's 22 mutants, and 6 of
  them ran a repository file at run time (a re-exported or wrapped helper, a spawner passed
  as a parameter, `await import('node:child_process')`, `getBuiltinModule`, a module in a
  subdirectory). It is replaced by `backend/src/services/scanners/spawn/chokepoint.ts`, the
  only file that may reference a process-starting or code-evaluating primitive, and every
  file that started a process now calls it with its adapter id. The chokepoint refuses, on
  every call and also in production, an undeclared adapter or program, a call from another
  file, a relative program or one that resolves under the target or a writable directory,
  a shell or interpreter outside a gated adapter, a gated adapter without the opt-in,
  `shell` in the options (also spread or inherited), and per-tool arguments that run a
  program (tar, git `-c`, docker, find, curl, `timeout`'s inner program); git's safe values
  are now appended last. Loading it outside the test runner replaces the process-starting
  functions of `child_process`, `worker_threads`, `cluster`, `vm`, `process.binding` and
  `process.dlopen` with guards. A refusal is a `tool_error`, and the pipeline reports a
  scanner that had one as failed even when the scanner caught it.
  `spawn/chokepoint.static.test.ts` fails when any other file under `backend/src` (every
  subdirectory) or any script copied into an image names one of the primitives, by
  identifier, member, element key or string. Shell command strings in non-gated adapters
  became argv calls; `simple-git` was removed. See the README for the full rules and what
  they do not cover (`eval` and the `Function` constructors are denied statically only).
  Checked with mutants, each alone on a clean clone against the full backend suite: an
  independent check's 27 and its 22 (re-anchored to the chokepoint) and 23 of our own aimed
  at the chokepoint. All 72 fail a test that does not measure time. The six that ran a
  repository file on the previous release were run on this code outside the test runner,
  in `node:22` and in the scanner image: each start was refused and none wrote its marker.
  Across the 67 adapters of a `full` scan of this repository, the outcomes match the
  previous image's except libyear's (below), so no legitimate start was refused.
- **libyear's npm leg never ran (bug).** It named one file for npm's user and global
  configs, and npm 11.21.1 (the image's) refuses that ("double-loading config ... as
  global, previously loaded as user", exit 1), so every libyear npm result was "not
  checked". The two configs are now two empty private files. Measured on this
  release's image: the leg checked a fixture's packages from npm's own registry, a hostile
  `.npmrc`, `.yarnrc`, `.yarnrc.yml` and install scripts changed nothing, and the private
  directory held only the two empty configs and the manifests. Now that it runs, the leg
  contacts registry.npmjs.org and fetches a URL dependency from the host the repository's
  `package.json` names; the README lists that with the other requests to hosts a
  repository chooses. A git dependency still fails the leg, reported as not checked (on
  this release with a parse error as the reason).
- **socket contacts registry.npmjs.org (disclosure).** socket's scan looks packages up on
  registry.npmjs.org (DNS and TLS in the egress catcher). The shipped CLI (1.1.158) has no offline flag or
  variable, so the README lists the contact. pmd (on a Java fixture), scancode and cosign
  were measured too: pmd and scancode contacted nothing; cosign skipped, since no image was
  configured.
- **The time bound of the end-of-run sweep has a test.** `sweepTagged` reads its clock from
  `SWEEP_CLOCK`, and a test with a fake clock fails when the `SWEEP_MAX_MS` check is
  removed.
- **The spawnInRunHome test raced (tests).** It read the daemon's output file as soon as
  the file existed, which `>` creates empty; at load 19-31 it read `''`. The daemon now
  writes the file by rename and the test waits for a whole line or the daemon's exit.
  32 runs in a row at load averages of 23 to 71 all passed.
- **Corrections to the 2026-11-02 entries and the README.** The pid peak for five scans at
  once was measured again, twice: on this release's image one scan peaked at 167 and 156,
  and five at once at 593 and 625. The largest five-scan peak measured is still the independent check's 705 on the
  previous image, so 2400 is 3.4x, not 3.7x. The "56 mutants" sentence had no surviving log
  for 20 of them and is replaced by the mutant runs above. The analyzer did not find every
  process start (above). The git check was an `includes()` of the safe values, which a
  later `-c` overrode. The zap and llm-agent exceptions matched source text only; they are
  now checked by value (the real path of ZAP's files, the worker by name). The egress
  section omitted socket, pmd, scancode and cosign.
- **The scanner-extended image has 29 accepted-risk rows (was 33).** This build pulled pip
  26.3 (it had 26.2.2), whose vendored msgpack and urllib3 are fixed; its vendored setuptools
  70.3.0 is not. `docs/SECURITY-ACCEPTED-RISK.md` matches image-risk's rows again.
- **Tests that failed on a loaded host or in a clone under /tmp (tests).** Three tool-env
  cases compared the tool's PATH with the runner's; the chokepoint drops PATH directories
  under a writable root, so they now expect the chokepoint's PATH. The static rule skips a
  file another test deleted between the walk and the read. Five bridge tests gave the
  bridge a 1.2-1.5 s timeout that a loaded host's child start outran; they use 8 s.

### The pid cap is valid Compose; eslint-security loads nothing from /tmp; the classification is default-deny; trivy, kube-linter and schemathesis stay off repository-chosen hosts; timing tests hold on a busy host (2026-11-02)
- **Both compose files were invalid (bug, release blocker).** The 2026-11-02 entry below put
  `pids_limit` next to the scanner service's `deploy.resources.limits`, and Compose rejects
  that combination: `docker compose -f docker-compose.yml config` (and the prod file, and
  with the scanner-extended override) failed with "can't set distinct values on
  'pids_limit' and 'deploy.resources.limits.pids'", so neither stack started. The cap is
  now `deploy.resources.limits.pids: ${SCANNER_PIDS_LIMIT:-2400}`, `init: true` is kept, and
  `compose-render.test.ts` runs `docker compose config` on the three combinations and checks
  `init` and the pid cap in the rendered file (it skips with a banner where Docker is not
  available; `COMPOSE_RENDER_REQUIRED=1` makes that a failure). Measured peak on this
  release's image, every scanner of the `full` profile on this repository: one scan
  peaked at 160, five at once at 569. 2400 is 3.7x the largest peak measured for five
  at once (654, an independent check), not "about 4x".
- **eslint-security loaded a `node_modules` left in `/tmp` (security, default mode).** Its
  runner lives in a private directory under `/tmp`, and Node resolves a bare `require()`
  through every ancestor's `node_modules` before `NODE_PATH`. An independent check showed an
  opt-in run's artillery processor (no surviving process) leaving
  `/tmp/node_modules/eslint`; the next default eslint-security run loaded it, and the next
  default nuclei scan loaded 9,861 templates and sent 8 packets to www.rdap.net. ESLint and
  its plugins are now resolved with `require.resolve(name, { paths: [tools] })` from
  `/opt/scanner-tools/node_modules`, and a module that resolves outside that directory is
  refused. Measured: 0 markers, 0 packets,
  9,860 templates. The other runners and helpers written under `/tmp` were
  audited for the same ancestor lookup: spectral's resolver loads through `require.main`
  (spectral's own install), jscpd runs from a private directory with an explicit
  `--config`, libyear's npm runs in a private directory with its own `package.json` and
  configs, giskard runs `python3 -I`, and oxlint, vale and poutine get explicit configs. A
  wider plant in `/tmp`, `/var/tmp` and `/dev/shm` (every Node package of the image, Python
  modules shadowing common imports, tool config files and a `.git` with a marker
  `core.fsmonitor`) gave 0 markers and no `xmark` file in both images, and the default nuclei scan after them loaded 9,860 templates and contacted nothing but the target in default mode on this image. Files an opt-in run
  leaves in the shared scratch areas are not removed between scans; the README now says so
  instead of implying that a run's writes end with it.
- **The scanner classification is default-deny (security).** The static rule matched a
  list of risky shapes, and an independent check's 27 mutants left 11 alive under the full
  suite (`./build.sh`, `bash <file>`, `sh -c` in the target, an absolute interpreter path, a
  program held in a constant, the target through another variable, `terraform init` in a new
  reviewed-safe file, a `Worker` on a target file, typos gaining a repository script, libyear
  copying the repository's `.npmrc`, giskard putting `""` back on `sys.path`). Each scanner
  file's declaration now lists the exact programs it starts, and
  `repo-code-classes.test.ts` finds every process start with the TypeScript compiler (see
  the README) and fails on any program not declared or not resolvable, a shell, an
  interpreter given a target path, a relative path or a path in a writable directory, a
  package manager or build tool outside a gated file, or code loaded in a way it cannot
  follow. Reviewed-safe programs are listed in `REVIEWED_SAFE_TOOLS`, each with its reason.
  New checks: libyear's private directory holds only the manifests and lockfiles;
  giskard's Python (run for real) has neither `""` nor the target on `sys.path`; every OPA
  call's capabilities allow no host. The independent check's 27 mutants and its 9 for the
  sweep and the compose cap (its compose sites moved to the new form), plus 20 of our
  own, all fail the full backend suite, run once per mutant.
- **trivy, kube-linter and schemathesis contacted hosts the repository chose (security,
  default mode).** Measured in the egress catcher on the previous image: trivy fetched the
  Maven repositories a `pom.xml` names and the remote terraform modules a `.tf` file names,
  and checked for updates; kube-linter's `lint .` built a `kustomization.yaml` and kustomize
  fetched its remote resource; schemathesis fetched a remote `$ref`. Now:
  - trivy runs with `--offline-scan --skip-check-update --skip-version-check
    --disable-telemetry` on the filesystem and the image scan (`TRIVY_OFFLINE_FLAGS`): the
    Maven repositories and trivy's own hosts get nothing. **trivy still fetches the remote
    terraform modules a repository names** (git, HTTP and registry sources): no trivy flag
    stops that short of turning off its terraform scanning. That is a request from inside
    the scanner's network to a host and path the repository chose (SSRF); the README says
    so.
  - kube-linter is handed chart directories and YAML files, never a directory, so no
    kustomization is built; a kustomization's own file is not linted and its patches are
    not applied.
  - schemathesis is not run on a spec with a `$ref` that names a URL or a file outside the
    target (followed through the local files it references); the result is
    `analysis_incomplete`, naming the references.

  Measured on this release's images, every default-profile adapter and every reviewed-safe
  and neutralised adapter, one step each, on a fixture with all of the above: trivy contacted only the three terraform module hosts (DNS and TLS; before: also the `pom.xml` repository, repo.maven.apache.org, mirror.gcr.io and check.trivy.dev, 72 catcher events in a raw run); kube-linter and schemathesis contacted nothing (before: 4 events each in the independent check: DNS lookups of the remote host, a SYN and a TLS connection); opengrep (semgrep.dev, metrics.semgrep.dev), kubeconform (raw.githubusercontent.com), syft (toolbox-data.anchore.io) and package-validator (registry.npmjs.org) contacted their vendor hosts, as on the previous image; every other adapter contacted nothing; the default nuclei scan after them loaded 9,860 templates and contacted nothing but the target. The README lists exactly this.
- **Timing tests hold on a busy host (tests).** An independent check saw eight tests with
  absolute wall-clock bounds fail at load averages of 9 to 57 with nothing wrong. Each is
  changed so that it still fails on the regression it is for:
  - the redaction cost tests (the 100 KB input, R2-T37, R2-T38) measure CPU time
    (`process.cpuUsage`), interleaved, best of 5, with the same bounds (128 ms, 25x);
  - T46 and "list_files lists inventory and grep matches" run with a 60 s grep budget
    instead of 2 s, because a grep worker's start under `--import tsx` outran the budget on
    a loaded host (the budget's own tests set 250 ms);
  - the n8n coverage-verdict test imports the router in `beforeAll`, so its first test does
    not pay for the module graph inside its 10 s;
  - the process-group tests (g3, g4, g5, g6, the overflow cases, "the timeout SIGKILL ends
    it", the default grace) and dalfox's budget tests get `slack()` on their upper bounds,
    capped below the failure each one catches (a 30 s or 60 s sleep left running, or a
    grace period waited out; those cases now use a 20 s grace);
  - "sweepTagged repeats until SWEEP_QUIET_PASSES ..." no longer depends on the clock: the
    late process is started before the sweep and the clock is held during it.
  - A fresh-clone full-suite run at a load average of 45-86 failed the R4-1 linear-scaling
    test (3.6 ms to 96.8 ms, a ratio of 27 against 20) with nothing wrong. It, R4-4,
    REQ-SB-SEC-046 and the file-parser omap test now measure CPU time with the same
    bounds; the k8s-detection document-cap test's wall-clock bound (its stall bound is
    already CPU time), argv-exec-kill, argv-exec-shell and execFileNoThrow get `slack()`
    capped below the failure each catches.
  - `consent-gate.test.ts` writes and deletes a fixture in `src` while other test files
    run, and a fresh-clone run failed `consent-disclosures` on ENOENT. The source sweeps
    in it, `inc-a-claude-exec-containment`, `bridge-static-clauses` and
    `files-analyzed-semantics` skip a listed file that is gone (any other read error still
    fails).
  - `consent-gate.test.ts`'s whole-tree sweep and its whole-project `tsc` run outran their
    10 s and 60 s test timeouts at a load average of about 200; they get `testTimeout()`
    (12 s more, none under `npm run test:perf`). What they check is not a duration.

  `npm run test:perf` (`CODEHARDENER_PERF_STRICT=1`) runs the tight, idle-host bounds.
  Measured with 32 busy loops and two concurrent runs of the redaction, process-group,
  dalfox and n8n coverage-verdict test files, three rounds
  each: before, 4 of 6 runs failed (the 100 KB test at 139-250 ms, R2-T38 at 140-188 ms; load averages 55-161); after, 6 of 6 passed, 143 of 143 tests each (load averages 143-224).

### Tools that load repository code through a config or a policy are neutralised; the classification is enforced; eslint-security reports what it finds; checkov stays offline; the scanner has a process cap (2026-11-02)
- **Correction to the 2026-11-01 entry (security).** It said repository code runs only with
  `CODEHARDENER_RUN_REPO_CODE=1`. An independent check found three adapters outside the gate
  that ran repository-controlled code by default, and two of them reproduced the cross-scan
  leak that entry was written to close. With the escapee of that check started from the
  repository, the next default nuclei scan loaded 9,861 templates and sent 4 packets to
  www.rdap.net:
  - **jscpd** read the repository's `.jscpd.json` (or the `jscpd` key of `package.json`).
    Its `store`, `reporters` and `listeners` go into `require("@jscpd/" + name + "-store")`,
    so a `../` in the name loads any file of the repository. jscpd now runs from a private
    directory with an empty `--config` of its own and the target as a path argument.
    Measured on this image: 0 packets, 9,860 templates.
  - **libyear's npm leg** ran in `/scan-target`, so npm read the repository's `.npmrc`,
    whose `git=` named a repository script that npm ran as git. The leg now runs in a
    private copy of `package.json` and the lockfiles, with empty private user and global
    configs, `--ignore-scripts` and `--git=/bin/false`. A git dependency then fails the
    leg, which is reported as not checked. Measured: 0 packets, 9,860 templates.
  - **OPA** evaluated the repository's Rego (`opa test`), and a policy's `http.send` reached
    a host the policy chose (3 events: the DNS query twice, a SYN and the request;
    `net.lookup_ip_addr` added 2 more queries). `opa check` and `opa test` now run with
    OPA's own capabilities plus `allow_net: []`, so both builtins are refused for every
    host before any lookup. Measured: 0. A policy test that mocks `http.send` with `with`
    still runs.
- **Found in the re-audit of every adapter**, each measured with a marker the repository's
  code writes:
  - **vale** used the repository's `.vale.ini`, whose `Transform` names an XSLT stylesheet
    that vale runs through xsltproc. A repository stylesheet's `exsl:document` wrote a file
    in `/tmp` from the default image. vale now uses the repository's `.vale.ini` only with
    the opt-in, and always passes `--no-global`. The default style is now
    `[*.{md,rst,adoc}]` rather than `[*]`: with `[*]`, a repository with an `.xml` file made
    vale fail the run (`E100: no XSLT transform provided`).
  - **poutine** read a repository `.poutine.yml`, whose `include` compiles Rego from the
    repository. poutine gets an empty `--config` of its own and `--disable-version-check`.
  - **RESTler's** fuzzer imports and runs the Python grammar RESTler compiles from the
    repository's API spec. RESTler is now gated with the other repository-code scanners.
- **The classification is enforced, not curated.** Every source file under
  `backend/src/services/scanners/` is declared in `repo-code-classes.ts` as gated,
  neutralised, reviewed-safe or a helper, with the programs it starts.
  `repo-code-classes.test.ts` fails when:
  - a file has no declaration, or `SCANNER_MAP` and the declarations disagree;
  - a gated scanner does not call the gate, or `REPO_CODE_SCANNERS` differs from the gated
    set;
  - a neutralised scanner lacks its neutralisation;
  - a file that touches `/scan-target` starts an interpreter, package manager, test runner,
    build tool, policy engine or config-as-code tool, or loads a path in the target with
    `require()` or `import`, without being declared gated or neutralised for exactly those
    programs.

  `repo-code.test.ts` runs every gated and neutralised scanner without the opt-in and checks
  what it started, from where, and with which config. `backend/tests/repo-code-markers/`
  holds a fixture per gated and neutralised scanner that plants code writing a marker;
  `run-markers.sh <image> 0` runs each one in a scanner image. The static rule sees the
  programs a file starts. It cannot see a tool that loads its input as code on its own: the
  per-tool review recorded in `repo-code-classes.ts` covers that, and it is a review, not a
  proof. 27 mutants of the gate, the neutralisations, the declarations and the rule (a gate
  call removed, a new adapter that runs `npm test` with no declaration or declared safe, a
  neutralisation reverted) all fail the suite. (Corrected in the entry above: an independent
  check's 27 further mutants left 11 alive under the full suite, and the rule was replaced.)
- **eslint-security reports what ESLint finds, and is not clean when ESLint did not run
  (bug, false clean).** ESLint 10 loads only flat configs, so the adapter's `--config <json>`
  linted nothing and the adapter reported a successful scan with 0 findings on a file with
  `eval`, `child_process.exec` with concatenation and a non-literal `RegExp`. It now runs
  through ESLint's API with the image's security plugins and no config file looked up or
  loaded (`overrideConfigFile: true`), so the repository cannot name a plugin. An operator's
  `/configs/eslint-security.json` is still honoured for its rules. On the same file it now
  reports 4 findings (`detect-child-process`, `detect-eval-with-expression`,
  `detect-non-literal-regexp`, `detect-non-literal-fs-filename`). ESLint failing, or output
  that does not parse, is a tool error. Files ESLint could not parse, or no file linted,
  make the result `analysis_incomplete`.
- **checkov stays offline (security, extended image).** By default, with no repository
  `.checkov.yaml`, checkov looked up and connected to api0.prismacloud.io and pypi.org
  (15 events in the egress catcher). It now runs with `--skip-download` and
  `CKV_SKIP_PACKAGE_UPDATE_CHECK=true`. Measured on this image: 0, with the same 10 findings events.
- **Tests:** two tests that failed a fresh-clone full run some of the time are fixed, not
  skipped. The overflow-timer test counted every live timer in the process; it now tracks
  the timers it armed. The linear-scaling test took one timing per size; it now takes the
  fastest of 5. `SWEEP_QUIET_PASSES=3` and `SWEEP_MAX_MS=150` are pinned by a test, with
  the measurement in the code: the independent check's in-image hopper probe gave 3 of 40
  survivors with 1 quiet pass and 8 of 40 with 0 ms, against 0 of 40 at the shipped values.
- **The scanner container has a process cap and an init (security, operations).** An
  uncapped container in which something forks without end can exhaust the Docker host's
  process table and take the host's other containers down. `docker-compose.yml` and
  `docker-compose.prod.yml` now give the scanner service `init: true` (Docker's init in
  front of the image's tini) and a pid cap of `${SCANNER_PIDS_LIMIT:-2400}` (as first
  written a top-level `pids_limit`, which Compose rejects next to the service's `deploy`
  limits; corrected in the entry above to `deploy.resources.limits.pids`). Measured in
  the scanner image with the cgroup's `pids.peak`, every scanner of the `full` profile, 5
  at a time, on this repository: one scan peaked at 172 by default and 183 with the
  opt-in, five at once (the scan worker then ran up to 5 jobs; it runs one since the
  2026-11-05 entry) at 546 and 596. (An
  independent check measured 654 for five at once; the default is 3.7x that, not
  "about 4x" as first written. See the entry above.) A fork storm in
  a container capped at 64 got `EAGAIN` 1,713 times while other containers on the host
  stayed healthy. Helm has no pod-level pid field. `values.yaml` and the README point at
  the kubelet's `podPidsLimit`. The marker runner starts its containers with `--init
  --pids-limit 512`. **Upgrade action:** if scans fail with `EAGAIN`, raise
  `SCANNER_PIDS_LIMIT` in the environment file.
- **Docs:** the README sentence "None of this applies by default, because then no
  repository code runs" is replaced with what was measured and what it covers. The README
  now lists the neutralised tools, and the egress section says that lychee and the package
  managers contact hosts the repository names, by design.

### Scanners that run repository code are opt-in; the sweep catches pid hoppers; no secret by name; git re-clones (2026-11-01)
- **Repository code runs only with `CODEHARDENER_RUN_REPO_CODE=1` (security, behaviour
  change).** (Incomplete as first written; corrected in the 2026-11-02 entry above.) An independent check showed that code from the scanned repository (an npm
  `postinstall`) could start a process that outlived the end-of-run sweep and changed the
  next scan: the next default nuclei scan loaded 9,861 templates and connected to
  www.rdap.net. Scans run as one user in one long-lived container, so this cannot be closed
  while repository code runs there. Every scanner that executes the scanned repository's
  code (`REPO_CODE_SCANNERS` in `backend/src/services/scanners/repo-code.ts`) now reports
  `skipped: runs repository code; opt-in with CODEHARDENER_RUN_REPO_CODE=1` unless the
  operator sets that variable to exactly `1`. The scanners are jest, c8, stryker, fast-check,
  knip, pytest, hypothesis, mutmut, pitest, AFL++, artillery, locust, backstop,
  Playwright, phpstan, cdxgen, LicenseFinder, newman and conftest. checkov is included when
  the repository has a `.checkov.yaml`, pa11y when it has a `.pa11yci`, and libyear's pip
  leg when it has a `requirements.txt`. The skip reason, `repo_code_not_opted_in`, is a
  coverage gap in the quality score and in the dashboard, never a clean result.
  `docker-compose.yml`, `docker-compose.prod.yml`, the Helm value `scanner.runRepoCode` and
  `.env.example` carry the setting, default off. **Setting it runs untrusted code from the
  scanned repository inside the scanner. A process it starts can outlive the run and affect
  later scans, nuclei's egress included. Enable it only for repositories you trust.**
  - Found while listing them, each measured in the image with a marker file the
    repository's code writes. A `.checkov.yaml` `external-checks-dir` made checkov import
    Python from the repository. A `.pa11yci` naming `runners`/`reporters` made pa11y-ci
    `require()` the repository's files. A `requirements.txt` entry `./` with an in-tree
    build backend made libyear's `pip install` run it. An `.oxlintrc.json` `jsPlugins` entry
    made oxlint (default image) run the repository's JavaScript. Each wrote its marker on the
    previous image, and writes none by default now. oxlint keeps running by default with an
    empty configuration of its own (`-c <file> --disable-nested-config`), and giskard's
    python now runs with `-I`, so the repository directory is not on `sys.path`.
  - **Measured in the egress catcher, with the escapee fixtures of the independent check**
    (a `postinstall` that starts an escapee, then a default nuclei scan in the same
    container). The previous image sent 4 packets to www.rdap.net for each of `env -i`,
    non-dumpable, pid-hopping and fast pid-hopping escapees, and 0 for a plain tagged one.
    This image, by default, with jest, pytest, stryker, c8, knip, fast-check, hypothesis,
    mutmut, artillery, locust and AFL++ run against the fixture first, sent 0 for all five
    (nuclei loaded 9,860 templates, the store as shipped). With the opt-in, the `env -i` and
    non-dumpable escapees still leaked 4 packets each. That is the documented limit of the
    opt-in. The pid hoppers and the tagged one gave 0.
- **The end-of-run sweep catches a pid hopper (security).** A process that keeps its run tag
  but forks its successor and exits got past the sweep 8 times in 10 in the independent
  check, because the sweep stopped at the first pass that found nothing new. Each pass now
  sends SIGKILL to every tagged process still running and to its process group, which also
  reaches a member of that group that cleared its environment. Passes repeat until 3 in a
  row (`SWEEP_QUIET_PASSES`) find nothing running and see no listed process vanish between
  the listing and the read, at most 500 passes or 150 ms (`SWEEP_MAX_PASSES`,
  `SWEEP_MAX_MS`). Measured in the image (tini, 10 trials per hopper): the previous sweep
  let hoppers survive in 11 and then 10 of 40 runs, this one in 0 of 40. The hoppers tested are
  sleeping 0.5 ms, sleeping 0.2 ms, not sleeping, and starting a new session in every
  generation. The sweep needs an init that reaps orphans, as the image's tini does. In a
  container with no init, the hopper's zombies filled `/proc`, and 10 of 10 hoppers
  survived. It still misses a process that cleared its environment or made itself
  non-dumpable once no tagged process is left in its group. With repository code off by
  default, that only matters with the opt-in.
- **An adapter can no longer hand a tool a credential by name (security).** Names were
  already dropped for the worker's own secrets. Now any name that looks like a token,
  secret, key or password (`*_TOKEN`, `*_SECRET*`, `*_KEY`, `*_PASSWORD`) is dropped too, as
  are the `AWS_*`, `GH_*`, `GITHUB_*` and `NPM_*` families, `NODE_OPTIONS`, `LD_*` and
  `DYLD_*`, and proxy variables without `CODEHARDENER_TOOL_PROXY=1`. `SOCKET_API_KEY` is
  the one named exception; socket runs no repository code, and a test checks that no
  repository-code scanner names a denied variable. `NODE_*` from the worker passes only by
  exact name (`NODE_ENV`, `NODE_PATH`, `NODE_VERSION`). The ZAP daemon starts through
  `spawnInRunHome`, which deletes its home when it exits or fails to start.
- **git never updates a checkout in place (security).** Repository code could write
  `/scan-target/.git/hooks/*` or `.git/config`. The independent check measured a planted
  `post-checkout` hook running in the next scan of the same repository, with the clone's
  `Authorization` header in its environment. Every scan now empties `/scan-target` and
  clones again. Every git call carries `-c core.hooksPath=/dev/null -c core.fsmonitor=`,
  scorecard's `git archive` included. The credential goes only to the clone and the
  pinned-commit fetch, never to the local calls. Each scan therefore downloads the branch
  again (`--depth 1`).
- **Docs:** the README's writable-paths sentence now also lists `/var/tmp`, `/dev/shm`
  and `/dev/mqueue`. The cross-scan and nuclei sentences in the README and above now say
  which mode they hold in.
- **Upgrade action:** if your scans relied on any scanner listed above, set
  `CODEHARDENER_RUN_REPO_CODE=1` for the scanner service, and only for repositories you
  trust. Otherwise those scanners now appear as gaps, and the quality score is capped
  accordingly.

### Scanner image: no Playwright browsers (2026-10-29)
The Playwright browser install never worked on this image, on any architecture: Alpine
has no apt-get (`playwright install --with-deps` failed with `sh: apt-get: not found`), and
Playwright's browser builds are glibc. (An earlier note blamed arm64. That was wrong.) The
image still carried, unscanned, two Chromium 153 glibc builds (661 MB in
`/root/.cache/ms-playwright`, from the lockfile's `@playwright/browser-chromium` install
script) and an x86-64 chromedriver in `/tmp` (from `chromedriver@152`'s install script).
Now: `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1` and `CHROMEDRIVER_SKIP_DOWNLOAD=true` are set
for every `npm ci`, the build fails if either path reappears, and the unpinned global
`playwright` CLI and its failing install line are gone. The Playwright scanner reports
`tool_not_installed`. The build's tool listing no longer runs `npx --yes jest` / `knip`,
which had left 191 MB of unpinned packages in `/root/.npm/_npx`. Alpine's own `chromium`
and `chromium-chromedriver` (apk, tracked by Alpine's secdb) stay for selenium-webdriver
and the other browser tools.

### Changed
- **API validation errors**: the `details` array of a `VALIDATION_ERROR` response now
  carries zod 4 issue objects (e.g. `code: "invalid_format"`, `format: "email"`) instead
  of zod 3's (`code: "invalid_string"`, `validation: "email"`). Clients that parse
  `details` should key on `path` and `message`. UUID path/body parameters keep zod 3's
  accepting shape (any 8-4-4-4-12 hex string).
- `deep` profile LLM stages are documented as requiring the bridge (or an operator-set
  `ANTHROPIC_API_KEY`), not an API key by default.
- Security contact in `SECURITY.md` §9.2 is GitHub private vulnerability reporting.
- Helm chart `version` and `appVersion` now track the release version (was 0.1.0 / 1.0.0).
- Scanner image: the `allure` binary and the htmlextra newman reporter are no longer
  installed (neither is used by any scanner); `ffuf -V` reports `2.3.0`, and
  `actionlint --version` reports "installed by building from source".

### Upgrade actions
1. **Create the bridge placeholder files before `docker compose up`**, even if you will
   not use the bridge (otherwise Docker creates directories at those paths):
   `mkdir -p ~/.claude/bridge && chmod 700 ~/.claude/bridge && touch ~/.claude/bridge/token ~/.claude/bridge/hmac-key && chmod 600 ~/.claude/bridge/*`
2. **Apply the new and changed SQL migrations** in order on an existing database:
   `025_llm_disclosure_correction.sql`, `026_scan_coverage.sql`,
   `027_consent_three_state.sql`. (`023` changed only in comments; `024` now also
   records itself in `schema_migrations` — no re-run needed.) Fresh installs get the
   full schema from `postgres/init.sql`.
3. Rebuild all three images: `docker compose build backend scanner dashboard`. This builds
   the **default** scanner image. If you rely on grype, dockle, poutine, newman,
   cdxgen, pa11y, backstopjs, checkov or LicenseFinder, or on pytest or libyear installing
   a target's Python dependencies, read the "scanner-extended" section of
   `docs/SECURITY-ACCEPTED-RISK.md` first. Then opt in with
   `docker compose -f docker-compose.yml -f docker-compose.scanner-extended.yml up -d --build scanner`.
   Without the opt-in, those scanners report `tool_not_installed`.
4. If you had set `ANTHROPIC_API_KEY` for the `deep` profile: it no longer reaches the
   containers. Use the bridge, or edit `docker-compose.yml` deliberately (see the
   comment there and `SECURITY.md` §8.3).
5. Optional new settings are listed at the end of `.env.example` (`LOCAL_CODE_DIR`,
   `DASHBOARD_PORT`, `DASHBOARD_DEV_MODE`, `CLAUDE_BRIDGE_*`). The acceptance suite
   reads `ACCEPTANCE_FIXTURE_PATH` (default `~/Code/vendor/codex-sec/...`).
6. **Set `N8N_PASSWORD`, `DD_SECRET_KEY` and `DD_AES_KEY` in `.env`** (2026-11-05):
   `docker-compose.yml` no longer starts without them. Keep `DD_AES_KEY` at its old value if
   DefectDojo already stores credentials. Give each CI integration its project id
   (`project-id` / `CODEHARDENER_PROJECT_ID` / `projectId`). Scans now run one at a time.
   See the 2026-11-05 entry.

## 0.1.0 — 2026-07-24

Initial public release.
