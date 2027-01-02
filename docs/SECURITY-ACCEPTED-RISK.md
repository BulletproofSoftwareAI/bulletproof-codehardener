# Accepted security risk — container images — bulletproof-codehardener

Generated 2026-10-29 by `image-risk.py` from `trivy image --severity HIGH,CRITICAL`
(trivy 0.69.1) on the 0.2.0 release-candidate images built from this tree, one run per image.
`image-risk.py` is the release-rule script shared by the bulletproof repositories
(`scripts/image-risk.py` in the bulletproof-marketplace repository); it is not vendored here.
Re-run 2026-10-31 on the two scanner images rebuilt that day, with the trivy DB of
2026-10-31T07:07Z. It found 2 new advisories in the default image, now fixed (see the
default section), and 5 new rows in the extended image (node-forge, time-gated).
Re-run 2026-11-03 on the images of Follow-up 19 (the spawn chokepoint). That build pulled
pip 26.3 into the extended image (it had pip 26.2.2). pip 26.3 vendors msgpack 1.2.4 and
urllib3 2.8.0, so their 4 rows are gone. It still vendors setuptools 70.3.0, so that row
stays. The extended image now has 29 rows; the other three images are unchanged.
Re-run 2026-11-04 on all four images, with the trivy DB of 2026-11-04T13:16Z (the result
was the same with that of 2026-11-03T19:16Z). The DB of 2026-11-03T19:16Z added HIGH
GHSA-p3jp-9v83-76w9 to the .NET runtime 8.0.32 in both scanner images (the default image
failed, the extended image had 30 rows). Both scanner images were
rebuilt with .NET 8.0.33, which fixes it (a recorded cooldown exception, see the default
section): the default image passes again, and the extended image has the same 29 rows as
before. backend and dashboard were not rebuilt and are unchanged.
Re-run 2026-11-05 on the two scanner images of Follow-up 25, with the trivy DB of
2026-11-05T13:09Z. The echo/v4 floor `v4.16.1` (published 2026-10-22, past the 14-day
cooldown on 2026-11-05) clears dalfox's 5 rows, and dalfox is back in the default image:
the default image passes with it, and the extended image has 24 rows (29 minus the 5
echo/v4 rows; no other row changed).
Re-run 2026-11-13 on the default scanner image only, rebuilt that day with the
golang.org/x/net floor `v0.62.0`, with the trivy DB of 2026-11-13T07:00Z: exit 0, 0 blocking,
0 accepted. The trivy DB of 2026-11-07 had added CVE-2026-78661 (x/net v0.60.0) to 12 Go
binaries of the default image, which is what 0.2.0 as released failed on. scanner-extended
was rebuilt and re-measured the same day with the same DB: exit 1, 16 rows. The 14 x/net
rows are gone. A first rebuild had 26 rows (the 24 of 2026-11-05 plus 2 node-forge 1.4.0
advisories new in the DB); the overrides node-forge `^1.4.1` (resolves 1.4.2) and body-parser
`^2.4.0` / `1.20.9`, past the cooldown since 2026-11-10, then cleared 10 of them. backend and dashboard
were not rebuilt or re-measured on 2026-11-13; their rows are the earlier measurements.
Re-run 2026-11-20 on the two scanner images of the 0.2.2 scanner tool refresh (CHANGELOG
0.2.2, "Scanner tool refresh"), with the trivy DB of 2026-11-19T19:04Z. A first build failed
both images: 24 HIGH Go stdlib CVE-2026-97054 rows (go 1.27.3, in every Go tool and the
toolchain) and 4 rows (1 CRITICAL, 3 HIGH) in Rust `zip` 8.6.0 inside the `selenium-manager`
binary of the selenium-webdriver 4.47.0 that `@axe-core/cli` 4.14.0 nested. The `release/0.2.2`
image pins the same go 1.27.3, so the stdlib rows came from the new DB, not from the refresh.
Rebuilt with go 1.27.4 (a recorded cooldown exception) and a scoped override
`@axe-core/cli` → selenium-webdriver 4.52.0 (past the cooldown, but outside the CLI's
declared `~4.47.0` range, so proven live; both in the default section): the default image passes
(exit 0, 0 blocking, 0 accepted), and the extended image has the same 16 rows as on
2026-11-13. backend and dashboard were not rebuilt or re-measured.
Re-run 2026-11-20 on all four images rebuilt from release/0.2.2 at c46ca49 (the tool refresh
plus the node 22.23.5 / next 16.4.6 re-pin), with the same trivy DB of 2026-11-19T19:04Z.
Every image is on `node:22.23.5-alpine3.23` (alpine 3.23.8). backend, dashboard and scanner
pass (exit 0, 0 blocking, 0 accepted), and scanner-extended has the same 16 rows.
First measurement of the `llm-runner` image (opt-in profile, `node:22.23.5-bookworm-slim`)
the same day: FAIL, 10 HIGH in the npm the node image bundles (identical on node 22.23.4).
npm is now removed from that image after the CLI install; it passes (see its section).
Measured 2027-01-01 before its first publish in 0.5.0: the dashboard image (linux/arm64). It passes
(exit 0, 0 blocking, 0 accepted).
Measured 2027-01-01 with trivy 0.76.2 and the trivy DB of 2026-12-31T07:08Z: the published backend image of 0.4.0
had 4 findings with a fix on each platform (cross-spawn 7.0.6: 1 CRITICAL, 2 HIGH; js-yaml 3.15.2: 1 HIGH). The
backend image built with the updated packages has 0, on linux/amd64 and linux/arm64.
With the same trivy and DB, the published scanner images of 0.4.0 have these
HIGH and CRITICAL findings, the same numbers on linux/amd64 and linux/arm64:

| Image of 0.4.0 | CRITICAL | HIGH | with a fix | without a fix |
|---|---:|---:|---:|---:|
| scanner | 2 | 189 | 189 | 2 |
| scanner-extended | 5 | 362 | 349 | 18 |

The updates in 0.5.0 (CHANGELOG, "Packages with known vulnerabilities are updated") remove most of them. The
scanner images with these updates have not been built and measured yet. By package, these remain in the default
image and have a fix that could not be taken: tar 7.5.22 inside npm (22; no npm release bundles a fixed one),
domutils 3.2.2 (2; cheerio 1.2.0, which artillery needs, gives wrong results with domutils 4), and mcp 1.29.0
(1; semgrep requires exactly this version). They are not accepted, so the release workflow stops on them. The
results of 2026-11 below are older and do not hold for this DB.

**From 0.5.0 on the release workflow applies its own rule** (`scripts/check-image-scan.mjs`, trivy 0.76.2), to all
four published images on both platforms, before it publishes any of them: a HIGH or CRITICAL finding that has a fix
stops the release, in OS packages and in application packages. Findings without a fix are printed and do not stop
it. That is less strict than the rule below for application packages without a fix. Images up to 0.4.0 were
published without a scan in the workflow and without a signature.

Rule applied: HIGH/CRITICAL findings in **base operating-system packages for which the
distribution has published no fixed version** are accepted and listed here. They cannot be
removed by upgrading; rebuilding the image picks a fix up automatically (each Dockerfile
upgrades OS packages at build time). Any vulnerability that HAS a fix, and any
vulnerability in an application (language) dependency, blocks a release instead and is
never accepted here.

| Image | Release artifact? | image-risk | Blocking | Accepted (OS, no fix) |
|---|---|---|---:|---:|
| backend | yes | PASS (exit 0) with the trivy DB of 2026-11-19T19:04Z, built 2026-11-20 on node 22.23.5 | 0 | 0 |
| dashboard | yes, from 0.5.0 | PASS (exit 0) with the trivy DB of 2026-12-31T07:08Z, built 2027-01-01 on node 22.23.5 (next 16.5.0), linux/arm64 | 0 | 0 |
| scanner (default) | yes | PASS (exit 0) with the trivy DB of 2026-11-19T19:04Z, built 2026-11-20 with go 1.27.4 and selenium-webdriver 4.52.0 under `@axe-core/cli`. 0.2.0 as released: FAIL (exit 1), 12 blocking, with the trivy DB of 2026-11-07 (see below) | 0 | 0 |
| scanner-extended (opt-in) | published as its own opt-in image (`codehardener-scanner-extended`), never as the scanner image | FAIL (exit 1), by design, with the trivy DB of 2026-11-19T19:04Z, built 2026-11-20 | 16 listed below (no golang.org/x/net, node-forge, body-parser, Go stdlib or zip row left) | 0 |
| llm-runner (opt-in profile) | no (built locally under its compose profile) | PASS (exit 0) with the trivy DB of 2026-11-19T19:04Z, built 2026-11-20 on node 22.23.5 with npm removed. Before that: FAIL (exit 1), 10 blocking, all in the bundled npm 10.9.9 | 0 | 38 |

## backend — `backend/Dockerfile`

Base OS: alpine 3.23.8, node 22.23.5 (measured 2026-11-20). image-risk: **PASS**.

Accepted: **0** (CRITICAL 0, HIGH 0).

| Severity | Package | Installed | CVE |
|---|---|---|---|

## dashboard — `dashboard/Dockerfile`

Base OS: alpine 3.23.8, node 22.23.5 (measured 2027-01-01). image-risk: **PASS**.

Accepted: **0** (CRITICAL 0, HIGH 0).

| Severity | Package | Installed | CVE |
|---|---|---|---|

## scanner (default) — `backend/Dockerfile.scanner`, target `scanner`

Built from this tree with `--target scanner`, on `node:22.23.5-alpine3.23@sha256:6868d4695b947ee120bffaa463fecd68cde370d7bfec92955e7c8ac576b4f475` (node 22.23.4 until 2026-11-20). A local image ID differs from build to build; the rows below identify the result. Base OS: alpine 3.23.8 (3.23.7 before 2026-11-20). image-risk exit code: **0** (PASS) with the trivy DB of 2026-11-19T19:04Z, on the image built 2026-11-20 (0.2.2 scanner tool refresh, go 1.27.4). Before that: **0** with the trivy DB of 2026-11-13T07:00Z, on the image built 2026-11-13 with the golang.org/x/net floor v0.62.0. The 0.2.0 image: **0** with the trivy DB of 2026-11-05, **1** (FAIL) with the trivy DB of 2026-11-07.

Blocking findings: **0**. Accepted OS findings (no upstream fix): **0**. The 0.2.0 image had 12 HIGH findings with the DB of 2026-11-07, all golang.org/x/net v0.60.0 CVE-2026-78661 (fixed in v0.62.0, published 2026-10-27, which left the 14-day dependency cooldown on 2026-11-10). `backend/scanner-go-tools/floors.txt` now sets the floor to v0.62.0; no cooldown exception was needed.

How the default image gets there (0.2.0 image split, details in CHANGELOG 0.2.0, "Scanner
image split"). The first 0.2.0 build had 847 findings and the first round of fixes brought that to 48. From there:

- **Go stdlib CVE-2026-111943 (18 findings, one per Go tool):** the `gotools` stage now
  builds with go 1.27.3, which has the fix. This is an **exception to the 14-day
  cooldown** the other pins follow: 1.27.3 was released 2026-10-19, 10 days before the
  2026-10-29 build. It is deliberate and recorded: the fix exists today, and the default
  image must not ship a fixable HIGH.
- **Go stdlib CVE-2026-97054 (24 findings: 17 Go tools and 7 toolchain binaries; new in
  the trivy DB of 2026-11-19T19:04Z, fixed in 1.27.4 / 1.26.11):** the `gotools` stage
  now builds with go 1.27.4 (`golang:1.27.4-alpine`, pinned by digest), and the build
  fails unless `go version` reports it. This is an **exception to the 14-day cooldown**
  (operator ruling 2026-11-20): 1.27.4 was released 2026-11-10, 10 days before the
  2026-11-20 build. `go version` on the built gosec, trivy and `/usr/local/go/bin/go`
  reports go1.27.4.
- **Rust `zip` 8.6.0 in selenium-manager (4 findings: CRITICAL CVE-2026-115905, HIGH
  CVE-2026-115907/-115908/-115909, fixed in zip 9.0.0 / 9.0.5):** `@axe-core/cli` 4.14.0
  nested its own selenium-webdriver 4.47.0, whose bundled `selenium-manager` binary
  carries zip 8.6.0. A scoped override (`"@axe-core/cli": {"selenium-webdriver":
  "4.52.0"}` in `backend/scanner-tools`) makes it use the hoisted 4.52.0; the lockfile has
  no nested copy left. 4.52.0 was published 2026-10-29, past the 14-day cooldown, but it
  is outside `@axe-core/cli`'s declared `~4.47.0` range, so it
  was proven live in the built image on 2026-11-20: `axe` 4.14.0 with the adapter's argv
  and `/usr/bin/chromedriver` found 7 violations on a test page, and the compiled
  `runAxeCore` returned `success: true` with 7 findings. Recorded as a deliberate
  override (operator ruling 2026-11-20).
- **.NET runtime 8.0.32 (1 finding, HIGH GHSA-p3jp-9v83-76w9 in
  `Microsoft.NETCore.App.Runtime`, fixed in 8.0.33; new in the trivy DB of
  2026-11-03T19:16Z):** the pinned runtime is now 8.0.33 (both SHA-512 pins recomputed over
  the downloaded tarballs on 2026-11-04). This is an **exception to the 14-day cooldown**:
  8.0.33 was released 2026-10-25, 10 days before the 2026-11-04 build. It is deliberate and
  recorded, as the Go 1.27.3 one is: the fix exists today, and the default image must not
  ship a fixable HIGH.
- **The Go toolchain itself (apk `go` 1.25.10, invisible to image-risk):** replaced by the
  same go 1.27.3 toolchain from the `gotools` stage, at `/usr/local/go`. See "Blind spots".
- **npm's bundled undici 6.29.0 (3 findings):** swapped for the 6.29.1 patch release
  inside the npm 11.21.1 install. This is an **exception to the 14-day cooldown**: 6.29.1
  was published 2026-10-15T14:19Z, 13 days 18 hours before the 2026-10-29 build. npm stays in the
  image because stryker, knip, jest, c8 and libyear run npm or npx at scan time.
  Since 2026-11-20 the image has npm 11.21.2, which bundles undici 6.29.1 itself; the
  swap is gone and the build asserts the bundled version instead.
- **follow-redirects 1.16.1 and joi 17.13.7 (2 findings, CVE-2026-116689 and
  CVE-2026-118772, new in the 2026-10-31 trivy DB):** the overrides `^1.16.2` and
  `^17.13.9` in `backend/scanner-tools`, and the lockfile changes only those two entries.
  This is an **exception to the 14-day cooldown**: follow-redirects 1.16.2 was published
  2026-10-25T21:32Z and joi 17.13.9 2026-10-28T10:04Z, 6 and 3 days before the 2026-10-31
  build. The default image must not ship a fixable HIGH.
- **pip (5 findings, vendored urllib3, msgpack and setuptools; no pip release fixes
  them):** pip is removed from the default runtime image. No tool needs pip to run. The
  pytest scanner used it only to install the scan target's Python dependencies; it now
  skips loudly with `tool_not_installed`. libyear no longer uses pip at all: its Python leg
  reads the versions the project pins and asks pypi.org for their release dates, on either
  image; its npm leg runs only with `CODEHARDENER_RUN_REPO_CODE=1`.
- **The tools whose advisories have no compatible fix today moved to `scanner-extended`:**
  grype, dockle, poutine, newman, cdxgen (with its atom jars), checkov and LicenseFinder.
  pa11y, pa11y-ci and backstopjs moved for extract-zip, which has no fixed release.
  backstopjs's express also pulls body-parser 1.20.8. Since 2026-11-20, pa11y 10.0.0 and
  pa11y-ci 5.0.0 use puppeteer 25 and no longer pull extract-zip (backstopjs's
  `@puppeteer/browsers` 2.3.0 is its only dependent); they stay in the extended image
  until a default-image build with them passes image-risk.
- **The time-gated ones moved too:** dalfox moved because echo/v4 4.16.1 only became
  cooldown-eligible on 2026-11-05. It is back in the default image since that date, built
  with the floor `v4.16.1` (0 findings). cdxgen's body-parser 2.3.0 has the same date.
  Since 2026-11-20 dalfox is 3.2.4, a Rust rewrite installed as a checksum-pinned release
  binary; it no longer comes from the `gotools` stage, and the echo/v4 floor is gone.

In the default image, every scanner for a moved tool skips with `tool_not_installed` and
the hint "Requires the scanner-extended image". The score counts that as a coverage gap;
it is never reported as clean (`backend/src/services/scanners/extended-image.ts`).

## scanner-extended (OPT-IN) — `backend/Dockerfile.scanner`, target `scanner-extended` — OPT-IN, PUBLISHED SEPARATELY

Built from this tree with `--target scanner-extended`, on `node:22.23.5-alpine3.23@sha256:6868d4695b947ee120bffaa463fecd68cde370d7bfec92955e7c8ac576b4f475` (node 22.23.4 until 2026-11-20). A local image ID differs from build to build; the rows below identify the result. Base OS: alpine 3.23.8 (3.23.7 before 2026-11-20). image-risk exit code: **1** (FAIL).

Blocking findings: **16** (trivy result rows; 16 rows below: CRITICAL 0, HIGH 16), measured 2026-11-13 and again 2026-11-20 (the same 16 rows, trivy DB of 2026-11-19T19:04Z). Accepted OS findings (no upstream fix): **0**.

| Severity | Package | Installed | Advisory | Fixed in | Location | Tool | Why | Clears |
|---|---|---|---|---|---|---|---|---|
| HIGH | `@faker-js/faker` | 5.5.3 | CVE-2026-73231 | 10.5.0 | Node.js | newman | @faker-js/faker 5.5.3, pinned by postman-collection; faker >= 8 crashes newman | no compatible fix |
| HIGH | `com.google.guava:guava` | 33.6.0-jre | CVE-2026-102554 | 33.7.2 | Java | cdxgen (@appthreat/atom 2.5.6 jars) | jars named exactly by atom's manifest; atom pinned exactly by cdxgen 12.8.x and 12.9.0 | no compatible fix (needs a cdxgen release on a fixed atom) |
| HIGH | `ecdsa` | 0.19.2 | CVE-2024-23342 | none | Python | checkov | ecdsa 0.19.2, CVE-2024-23342 (Minerva) never fixed; checkov requires it | no fixed release |
| HIGH | `extract-zip` | 2.0.1 | CVE-2026-19693 | none | Node.js | backstopjs (@puppeteer/browsers 2.3.0; pa11y 10 and pa11y-ci 5 no longer pull it since 2026-11-20) | every extract-zip release affected; only @puppeteer/browsers 3.x (puppeteer 25, node >= 22) drops it, and backstopjs is on puppeteer 22. The vulnerable path (browser download) is disabled by PUPPETEER_SKIP_DOWNLOAD | no fixed release |
| HIGH | `extract-zip` | 2.0.1 | CVE-2026-56876 | none | Node.js | backstopjs (@puppeteer/browsers 2.3.0; pa11y 10 and pa11y-ci 5 no longer pull it since 2026-11-20) | every extract-zip release affected; only @puppeteer/browsers 3.x (puppeteer 25, node >= 22) drops it, and backstopjs is on puppeteer 22. The vulnerable path (browser download) is disabled by PUPPETEER_SKIP_DOWNLOAD | no fixed release |
| HIGH | `github.com/docker/docker` | v27.3.1+incompatible | CVE-2026-41567 | none | usr/local/bin/dockle | dockle | no fixed version on the docker/docker module path; dockle unreleased since 2025-01 | no compatible fix |
| HIGH | `github.com/docker/docker` | v27.3.1+incompatible | CVE-2026-42306 | none | usr/local/bin/dockle | dockle | no fixed version on the docker/docker module path; dockle unreleased since 2025-01 | no compatible fix |
| HIGH | `github.com/docker/docker` | v28.5.2+incompatible | CVE-2026-41567 | none | usr/local/bin/grype | grype | no fixed version on the docker/docker module path | no compatible fix |
| HIGH | `github.com/docker/docker` | v28.5.2+incompatible | CVE-2026-42306 | none | usr/local/bin/grype | grype | no fixed version on the docker/docker module path | no compatible fix |
| HIGH | `github.com/go-git/go-billy/v6` | v6.0.0-20260328065524-593ae452e14d | CVE-2026-44973 | 6.0.0-alpha.1 | usr/local/bin/poutine | poutine | go-git/go-billy v6 pre-release pseudo-versions; the fixed tags do not compile with poutine 1.1.6 | no compatible fix (needs a poutine release) |
| HIGH | `github.com/go-git/go-git/v6` | v6.0.0-20260331140939-8126d61b3452 | CVE-2026-71556 | 6.0.0-alpha.5 | usr/local/bin/poutine | poutine | go-git/go-billy v6 pre-release pseudo-versions; the fixed tags do not compile with poutine 1.1.6 | no compatible fix (needs a poutine release) |
| HIGH | `org.msgpack:msgpack-core` | 0.9.10 | CVE-2026-21452 | 0.9.11 | Java | cdxgen (@appthreat/atom 2.5.6 jars) | jars named exactly by atom's manifest; atom pinned exactly by cdxgen 12.8.x and 12.9.0 | no compatible fix (needs a cdxgen release on a fixed atom) |
| HIGH | `org.typelevel:jawn-parser_3` | 1.6.0 | CVE-2026-59990 | 1.7.0 | Java | cdxgen (@appthreat/atom 2.5.6 jars) | jars named exactly by atom's manifest; atom pinned exactly by cdxgen 12.8.x and 12.9.0 | no compatible fix (needs a cdxgen release on a fixed atom) |
| HIGH | `org.typelevel:jawn-parser_3` | 1.6.0 | CVE-2026-61814 | 1.7.0 | Java | cdxgen (@appthreat/atom 2.5.6 jars) | jars named exactly by atom's manifest; atom pinned exactly by cdxgen 12.8.x and 12.9.0 | no compatible fix (needs a cdxgen release on a fixed atom) |
| HIGH | `rubyzip` | 2.4.1 | CVE-2026-85396 | >= 3.4.0 | Ruby | LicenseFinder 7.2.1 | license_finder requires rubyzip < 3; fixed only in 3.4.0 | no compatible fix |
| HIGH | `setuptools` | 70.3.0 | CVE-2025-47273 | 78.1.1 | Python | pip 26.3 (system pip3) | the version pip vendors in pip/_vendor (vendor.txt); no pip release vendors a fixed one | no fixed pip release |

**Why an image that fails the release rule is acceptable here.** It is acceptable only
because the image is **opt-in and disclosed**:

- It is never pulled or run by default. `docker compose up` pulls the default
  `codehardener-scanner` image (`docker compose build` builds the default `scanner` target),
  and the extended image needs the `docker-compose.scanner-extended.yml` override, which
  pulls `ghcr.io/bulletproofsoftwareai/codehardener-scanner-extended`, or an explicit
  `--target scanner-extended`.
- It is published only under its own name, `codehardener-scanner-extended`
  (`.github/workflows/release-images.yml`). It must not be published as the scanner image.
- Every remaining finding is listed above with the tool that brings it in.

image-risk exits 1 on this image, and that is expected. Do not make this image the
default, and do not publish it under the scanner image's name.

Summary of the 16 rows. **None has a compatible fixed release:**

  - grype and dockle, docker/docker: 4
  - poutine, go-git/go-billy v6: 2
  - newman, faker: 1
  - backstopjs, extract-zip: 2 (pa11y and pa11y-ci no longer pull it since 2026-11-20)
  - cdxgen, atom jars: 4
  - checkov, ecdsa: 1
  - LicenseFinder, rubyzip: 1
  - pip, vendored setuptools: 1

  Cleared since first listed: dalfox's 5 echo/v4 rows (2026-11-05, floor `v4.16.1`), and on
  2026-11-13 the 2 body-parser rows (overrides `^2.4.0` / `1.20.9` in
  `backend/scanner-extended-tools`) and all 8 node-forge rows (override `^1.4.1` in
  `backend/scanner-newman`, which resolves 1.4.2). The 8 include CVE-2026-85393, listed
  before as having no fix: trivy does not report it for 1.4.2.

  Each needs an upstream release. The options for each tool, recommended first, are in the
  CHANGELOG (0.2.0, "Scanner image split").

`npm audit --omit=dev` on `backend/scanner-extended-tools` also reports advisories that
trivy grades below HIGH or does not list: fast-uri, ip-address and qs. They are in this
opt-in image only. The default `backend/scanner-tools` lockfile has no HIGH or CRITICAL
under either tool (trivy: 0; `npm audit --omit=dev` on 2026-11-20: 2 low, 17 moderate; it was 3 low, 7 moderate before the 0.2.2 tool refresh).

## llm-runner (opt-in profile) — `llm-runner/Dockerfile`

Built from this tree with the repository root as context (as `docker-compose.yml` does), on
`node:22.23.5-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee`.
Base OS: debian 12.15. image-risk exit code: **0** (PASS) with the trivy DB of
2026-11-19T19:04Z, on the image built 2026-11-20. It only runs when an operator starts the
`llm-runner` profile (docs/AI-TRANSPORTS.md).

Blocking findings: **0**. The first measurement (2026-11-20, before the fix) had **10**
HIGH, all in the npm 10.9.9 that the node image bundles under
`/usr/local/lib/node_modules/npm`: brace-expansion 2.0.2 (CVE-2026-102276, -102278,
-13149, -14257, -69152), ip-address 10.1.0 (CVE-2026-69192), pacote 19.0.2 and 20.0.1
(CVE-2026-9496), picomatch 4.0.3 (CVE-2026-33671) and sigstore 3.1.0 (CVE-2026-48815). The
same 10 are in the node 22.23.4 image, so the node bump did not add them. Nothing in the
image runs npm (the bridge spawns only the `claude` binary, and the root filesystem is
read-only at run time), so the Dockerfile now removes npm and npx after installing and
checksum-verifying the CLI, and fails the build if either is still present. Checked in the
built image, run as compose runs it (uid 1001, read-only root, all capabilities dropped):
the bridge starts with CLI 2.1.325 (pinned, matches), its authenticated health check exits
0, and `npm` / `npx` are absent. An AI call through the bridge was not exercised (it needs
an operator credential).

Accepted OS findings (no upstream fix): **38** (CRITICAL 1, HIGH 37), all Debian 12
packages of the base image. Unlike the other Dockerfiles, `llm-runner/Dockerfile` does not
upgrade OS packages at build time; a Debian fix reaches the image when the pinned base
digest is bumped.

| Severity | Package | Installed | CVE |
|---|---|---|---|
| CRITICAL | zlib1g | 1:1.2.13.dfsg-1 | CVE-2023-45853 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | bsdutils | 1:2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | gzip | 1.12-1 | CVE-2026-41992 |
| HIGH | libacl1 | 2.3.1-3 | CVE-2026-54369 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libblkid1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libmount1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libpam-modules | 1.5.2-6+deb12u2 | CVE-2025-6020 |
| HIGH | libpam-modules-bin | 1.5.2-6+deb12u2 | CVE-2025-6020 |
| HIGH | libpam-runtime | 1.5.2-6+deb12u2 | CVE-2025-6020 |
| HIGH | libpam0g | 1.5.2-6+deb12u2 | CVE-2025-6020 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libsmartcols1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | libsystemd0 | 252.39-1~deb12u2 | CVE-2026-16742 |
| HIGH | libtinfo6 | 6.4-4 | CVE-2025-69720 |
| HIGH | libudev1 | 252.39-1~deb12u2 | CVE-2026-16742 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | libuuid1 | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | mount | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | ncurses-base | 6.4-4 | CVE-2025-69720 |
| HIGH | ncurses-bin | 6.4-4 | CVE-2025-69720 |
| HIGH | perl-base | 5.36.0-7+deb12u4 | CVE-2026-9538 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | util-linux | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-53613 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-53615 |
| HIGH | util-linux-extra | 2.38.1-5+deb12u3 | CVE-2026-78410 |
| HIGH | zlib1g | 1:1.2.13.dfsg-1 | CVE-2026-85091 |

## Running the scanned repository's own code (`CODEHARDENER_RUN_REPO_CODE=1`) — off by default

Not an image finding, but a risk an operator accepts by setting one variable, so it is
listed here.

Some scanners execute code from the repository they scan: npm `install` and its lifecycle
scripts, the repository's test suites (jest, c8, stryker, fast-check, pytest and its
`conftest.py`, hypothesis, mutmut, pitest, Playwright), its builds (AFL++'s
CMake/Makefile, Maven/Gradle), configs that load code (knip, phpstan, artillery's
processor, the locustfile, backstop.json scripts, a Postman collection's scripts, conftest's
Rego, a repository `.checkov.yaml`, a repository `.pa11yci`), and the package managers
cdxgen, LicenseFinder and libyear's npm leg run, and RESTler's fuzzer, which runs the
Python grammar RESTler generates from the repository's API spec. The full list, with what
each one runs, is `REPO_CODE_SCANNERS` in `backend/src/services/scanners/repo-code.ts`.
Tools that would load repository code through a config or a policy (jscpd, OPA, ESLint,
poutine, oxlint, vale, spectral, giskard) run neutralised instead; every
scanner file's class is declared in `repo-code-classes.ts` and checked on every process
start by the spawn chokepoint (`backend/src/services/scanners/spawn/chokepoint.ts`). The
chokepoint is a guardrail against developer mistakes, not a security boundary: it does not
contain code already running in the scanner process. The boundary is the default-off rule
below and, with the opt-in, the separate `repo-runner` container (SECURITY.md §3.2;
`docs/security/repo-code-isolation.md`).

**By default none of them runs.** Each reports `skipped: runs repository code; opt-in with
CODEHARDENER_RUN_REPO_CODE=1` (skip reason `repo_code_not_opted_in`). The quality score
counts that as a coverage gap, never as a clean result.

**Setting `CODEHARDENER_RUN_REPO_CODE=1` (exactly `1`) runs untrusted code from the
scanned repository in the `repo-runner` container**, started with
`docker compose --profile repo-code up -d --build`, and never in the scanner. Until 0.2.2
it ran in the scanner, as the scanner's user, where it could read the scanner's secrets,
reach the internal services and leave a process that changed a later scan (the independent
check measured an escapee writing nuclei's config into the next run's home). In the runner
it has no secret to read, no internal service to reach, a uid of its own per scan, and
its processes and files are removed when the scan's session ends. If the runner is not
running the steps are skipped (`repo_code_isolation_unavailable`).

What the operator still accepts by setting it:

- the code runs on your Docker host, in a container. A container is not a virtual
  machine: a kernel or container-runtime vulnerability is outside what this covers;
- it can reach the package indexes through the egress proxy, and whatever you add to
  `REPO_CODE_EGRESS_ALLOW`. It can send the repository's own contents there (publishing a
  package, for example);
- it can use the runner's memory, CPU, process and tmpfs limits up to the limit, and make
  its own scan's repo-code steps fail or report anything;
- results of those steps are the repository's own word.

**Enable it for repositories whose code you are prepared to run on that host.**

## Blind spots: what `trivy image` does not see

`trivy image`, and so image-risk, matches a binary that **belongs to an OS package** only
against the distribution's security database (Alpine secdb). It does not read the Go or
Rust module information compiled into that binary. A language runtime that was copied in
rather than installed as a package may not be fingerprinted at all. Neither case shows up
as a finding, so a clean image-risk run does not cover them.

**How this was checked (2026-10-29).** Inside each scanner image, every ELF file owned by
an apk package (from `/lib/apk/db/installed`) was copied out, together with the non-apk
runtimes (`/usr/local/bin/node`, `/usr/share/dotnet`, `/usr/local/go`). Then this ran on
the copies:
`trivy rootfs --skip-db-update --scanners vuln --list-all-pkgs --severity HIGH,CRITICAL`.

| Image | apk-owned ELF files | Non-apk runtime ELF files | HIGH/CRITICAL |
|---|---:|---:|---:|
| scanner, previous build (apk `go` 1.25.10) | 989 | 17 | **126**: 14 stdlib advisories × 9 binaries (`go`, `gofmt`, 7 in `pkg/tool`) |
| scanner-extended, previous build | 989 | 17 | **126**, the same 9 binaries |
| scanner (default), this release (node 22) | 969 | 85 | **0** |
| scanner-extended, this release (node 22) | 969 | 85 | **0** |

**Whole-filesystem re-sweep (this release, after the browser clean-up).** This sweep's
extractor walks the entire filesystem and takes every ELF file, not a chosen list. Its
results on this release:

| Image | apk-owned ELF | Other ELF | HIGH/CRITICAL |
|---|---:|---:|---:|
| scanner (default) | 969 | 239 (was 259) | **0** |
| scanner-extended | 969 | 293 (was 313) | 10, all already among its image-risk rows (27 then, 28 now) |
| backend | 20 | 11 | **0** |
| dashboard | 20 | 3 | **0** |

No `/root/.cache/ms-playwright`, `/root/.npm/_npx` or `/tmp/*/chromedriver` remains. The
one chromedriver binary left is Alpine's, from `chromium-chromedriver` 149.0.7827.53-r0;
the npm package's `bin/chromedriver` is a 418-byte node shim.

Positive control: the same command on the previous image's `/usr/bin/go` (a link to
`/usr/lib/go/bin/go`) reports stdlib v1.25.10 with 14 HIGH. On this release's
`/usr/local/go/bin/go` it reports stdlib v1.27.3 with 0.

What the sweep found, and what was done:

- **Go toolchain (apk `go` 1.25.10): fixed.** It was the only apk package carrying Go
  binaries. It is gone; gosec's toolchain is now go 1.27.3 (go 1.27.4 since 2026-11-20) from the digest-pinned `gotools`
  stage, at `/usr/local/go`. trivy rootfs reports v1.27.3 and 0 findings for all 10 of its
  binaries.
- **Rust: clean.** The only apk-owned Rust binary is `librav1e.so.0.8.1` (84 crates, 0
  HIGH/CRITICAL).
- **.NET 8.0.33 (`/usr/share/dotnet`): covered.** `trivy image` already reads its
  `*.deps.json` files.
- **Playwright's own browsers and an npm-installed chromedriver: removed.** A
  whole-filesystem sweep (every ELF file, not a chosen list)
  found two Chromium 153 glibc builds (661 MB, `/root/.cache/ms-playwright`) and an x86-64
  chromedriver 152 (`/tmp/152.0.7977.75/`). npm install scripts had left them there, and
  trivy fingerprints none of them. Browser downloads are now disabled for every `npm ci`,
  and the build fails if either path reappears. Re-sweep result: see the table above.
- **python3 3.12, openjdk 17, ruby 3.4, chromium (apk): covered.** They are apk packages, and
  Alpine's secdb tracks the runtimes themselves.
- **node runtime: fixed (was node 20.20.2, end-of-life).** Every image (scanner,
  scanner-extended, backend, dashboard) was built from `node:20-alpine`. trivy does not
  fingerprint the node binary, so no tool here reported on it. Node 20 has been
  end-of-life since 2026-04-30, and Node's security database (`nodejs/security-wg`,
  `vuln/core/index.json`) no longer assesses it. It lists 9 HIGH core advisories against
  22.x, 24.x and/or 26.x that do not mention 20.x: CVE-2026-48618, -48933, -56846, -56848,
  -58043, -105482, -105483, -106069 and -111497. All four images now use
  `node:22.23.4-alpine3.23` (pinned by digest). 22.23.4 carries every 22.x patch on that
  list. It was released 2026-10-20, 9 days before the build, so it is an **exception to
  the 14-day cooldown**: the eligible 22.23.3 lacks the fixes for CVE-2026-105482, -106069
  and -111497. The database's 22.x entries are all patched at or below 22.23.4
  (checked 2026-10-29 against the same index: 0 entries need a 22.x release above 22.23.4).
  **Since 2026-11-20 all four images use `node:22.23.5-alpine3.23` (pinned by digest).**
  22.23.5 was released 2026-11-11, 9 days before the build, so it is again an **exception
  to the 14-day cooldown**. Node's release index (`nodejs.org/dist/index.json`) marks it a
  security release, and the November 2026 security-release post lists 16 CVEs, 7 of them
  HIGH, across the 22.x, 24.x and 26.x lines (HTTP/2, HTTPS and TLS). On 2026-11-20 the
  security-wg index above had no November entries yet: it lists no advisory open at 22.23.5.

Re-run: `python3 image-risk.py <image> <out.md> --repo-name bulletproof-codehardener`, once
per image, with `image-risk.py` from the bulletproof-marketplace repository.
