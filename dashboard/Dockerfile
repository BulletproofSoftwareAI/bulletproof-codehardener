# Dashboard Dockerfile
# Base image pinned by digest, not by the mutable `node:22-alpine` tag.
# OpenSSF Scorecard's Pinned-Dependencies check counts an unpinned `FROM` as an
# unpinned dependency: the tag is republished, so two builds of the same commit
# can produce different images. This digest is the multi-arch OCI index for
# `node:22-alpine` (linux/amd64, arm64, arm/v6, arm/v7, ppc64le, s390x), so
# pinning it does not tie the build to one architecture.
#
# Renovate bumps this digest weekly (`.github/renovate.json`, `docker.pinDigests`).
# Without that, a digest pin would freeze the base image and silently accumulate
# OS CVEs — pinning and automated updating are a pair, not alternatives.
# Base: node 22.23.5 (LTS "Jod") on alpine 3.23. Node 20 is end-of-life since
# 2026-04-30. 22.23.5 (released 2026-11-11) is an EXCEPTION to the 14-day
# cooldown: the Node.js November 2026 security release fixes 7 HIGH CVEs
# (HTTP/2, TLS) unpatched in 22.23.4. Digest = multi-arch index, Docker Hub 2026-11-19.
FROM node:22.23.5-alpine3.23@sha256:6868d4695b947ee120bffaa463fecd68cde370d7bfec92955e7c8ac576b4f475 AS base
WORKDIR /app

# Dependencies
FROM base AS deps
RUN apk add --no-cache "libc6-compat~=1.1"
COPY package*.json ./
# `npm ci`, not `npm install`: resolved from package-lock.json, which is what
# `ci.yml` already runs for this package. `--legacy-peer-deps` is retained
# because the lockfile was generated with it.
RUN npm ci --legacy-peer-deps

# Builder
FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .

ENV NEXT_TELEMETRY_DISABLED=1
ENV NODE_ENV=production
# Server-side API URL for Docker internal network
ARG API_URL=http://backend:4000
ENV API_URL=$API_URL
# The API address for the browser is read when the container starts (DASHBOARD_API_URL,
# src/lib/api-url.ts). One given here is compiled in and wins over it.
ARG NEXT_PUBLIC_API_URL=
# Client-side env vars must be present at build time for Next.js to inline them
ARG NEXT_PUBLIC_DEV_MODE=false
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
ENV NEXT_PUBLIC_DEV_MODE=$NEXT_PUBLIC_DEV_MODE

RUN npm run build

# Runner
FROM base AS runner
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

RUN addgroup --system --gid 1001 nodejs \
  && adduser --system --uid 1001 nextjs

# Release hygiene: take every published Alpine security fix at build time (the
# digest-pinned base lags), then drop the npm CLI the base image bundles. The
# runtime only runs `node server.js`; the bundled npm carried HIGH/CRITICAL
# advisories in its own dependency tree (tar, glob, minimatch, sigstore, ...).
RUN apk upgrade --no-cache \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs

EXPOSE 3000
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/ || exit 1

CMD ["node", "server.js"]
