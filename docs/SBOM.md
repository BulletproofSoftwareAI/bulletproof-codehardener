# Software Bill of Materials (SBOM)

This document summarizes the Software Bill of Materials for Code Hardener. The
machine-readable CycloneDX 1.5 SBOMs are committed alongside it. They were regenerated
for 0.2.2 on 2026-11-30 from each package's lockfile with:

```bash
npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > docs/<package>.cyclonedx.json
```

(`--omit dev` excludes development-only dependencies, so these reflect what ships
at runtime.)

## SBOM files

| Package | SBOM | Runtime components |
|---------|------|--------------------|
| Backend API + MCP server (`backend/`) | [`backend.cyclonedx.json`](backend.cyclonedx.json) | 242 |
| Dashboard (`dashboard/`) | [`dashboard.cyclonedx.json`](dashboard.cyclonedx.json) | 102 |
| CLI (`cli/`) | [`cli.cyclonedx.json`](cli.cyclonedx.json) | 1 |
| Node SDK (`sdks/node/`) | [`sdk-node.cyclonedx.json`](sdk-node.cyclonedx.json) | 0 (dependency-free) |

## License distribution

Aggregated across the runtime dependency trees (declared licenses; a small
number of components declare compound expressions):

### Backend (242 components)

| License | Count |
|---------|-------|
| MIT | 217 |
| Apache-2.0 | 5 |
| BSD-2-Clause | 4 |
| BSD-3-Clause | 4 |
| BlueOak-1.0.0 | 4 |
| ISC | 3 |
| PSF-2.0 | 1 |
| 0BSD | 1 |
| none declared in the lockfile (busboy, jsonify, streamsearch) | 3 |

### Dashboard (102 components)

| License | Count |
|---------|-------|
| MIT | 55 |
| Apache-2.0 | 14 |
| ISC | 13 |
| LGPL-3.0-or-later | 10 |
| Apache-2.0 AND LGPL-3.0-or-later | 3 |
| BSD-3-Clause | 2 |
| Apache-2.0 AND LGPL-3.0-or-later AND MIT | 1 |
| MPL-2.0 OR Apache-2.0 | 1 |
| MIT AND Zlib | 1 |
| MIT AND ISC | 1 |
| none declared in the lockfile (rgbcolor) | 1 |

The declared licenses are OSI-approved and compatible with the project's own
**Apache-2.0** license. The `LGPL-3.0-or-later` components in the dashboard tree are sharp's prebuilt
libvips binaries (`@img/sharp-libvips-*`, one per platform; only the one for the build
platform is installed), consumed as unmodified libraries (dynamic linkage), consistent
with LGPL distribution terms.

## Key runtime dependencies (backend)

| Package | Version | Purpose |
|---------|---------|---------|
| express | ^4.21.0 | HTTP framework |
| @modelcontextprotocol/sdk | ^1.32.0 | MCP server/protocol |
| drizzle-orm | ^0.45.2 | Postgres ORM |
| pg | ^8.12.0 | Postgres driver |
| bullmq | ^5.12.0 | Job queue (scan worker) |
| ioredis | ^5.4.1 | Redis client |
| helmet | ^7.1.0 | HTTP security headers |
| jsonwebtoken | ^9.0.2 | JWT auth |
| argon2 / bcryptjs | ^0.44.0 / ^2.4.3 | Password hashing |
| multer | ^2.5.0 | Multipart upload handling |
| js-yaml | ^5.5.0 | YAML parsing |
| zod | ^4.6.7 | Input validation |
| stripe | ^20.3.1 | Billing |

Several transitive packages are pinned to patched versions via npm `overrides`
in `backend/package.json` (among them `fast-uri`, `hono`, `brace-expansion`, `esbuild`,
`qs`, `lodash`, `xml-crypto`) and in `dashboard/package.json` (among them `postcss`,
`sharp`, `dompurify`, `lodash`, `minimatch`) to
remediate known advisories.

## Base images

The backend, scanner and dashboard images are built on
**`node:22.23.5-alpine3.23`**, pinned by digest (`backend/Dockerfile`,
`backend/Dockerfile.scanner`, `dashboard/Dockerfile`); the scanner image
additionally installs the security tool binaries. The optional `llm-runner` image is
built on `node:22.23.5-bookworm-slim`. Both application images run as a non-root
user (UID 1001) at runtime.

`backend/Dockerfile.scanner` builds two scanner images: the default `scanner`
target and the opt-in `scanner-extended` target. Only the default one passes the
image release rule. The extended image carries tools with HIGH/CRITICAL advisories
that have no compatible fix, and those findings are listed per image in
[SECURITY-ACCEPTED-RISK.md](SECURITY-ACCEPTED-RISK.md). The CycloneDX files above
cover the npm packages only. They are not an SBOM of either scanner image, and they
make no claim about that image's vulnerability count.

## Regenerating the SBOM

Run from the repository root (each line enters and leaves its own directory):

```bash
(cd backend   && npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > ../docs/backend.cyclonedx.json)
(cd dashboard && npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > ../docs/dashboard.cyclonedx.json)
(cd cli       && npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > ../docs/cli.cyclonedx.json)
(cd sdks/node && npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > ../../docs/sdk-node.cyclonedx.json)
```

The platform can also emit an SBOM for any scanned project at runtime via the
`codehardener_sbom` MCP tool or the Syft-backed supply-chain scan profile.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
