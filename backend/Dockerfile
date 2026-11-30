# Build stage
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
FROM node:22.23.5-alpine3.23@sha256:6868d4695b947ee120bffaa463fecd68cde370d7bfec92955e7c8ac576b4f475 AS builder

WORKDIR /app

# Copy package files
COPY package*.json ./

# `npm ci`, not `npm install`: `npm install` resolves semver ranges at build
# time, so the same commit can produce a different dependency tree on every
# rebuild. Scorecard's Pinned-Dependencies check counts that as an unpinned
# dependency, and `package-lock.json` is already copied by the COPY above.
RUN npm ci

# Copy source code
COPY tsconfig.json ./
COPY src ./src

# Build TypeScript
RUN npm run build

# Production stage
FROM node:22.23.5-alpine3.23@sha256:6868d4695b947ee120bffaa463fecd68cde370d7bfec92955e7c8ac576b4f475 AS production

WORKDIR /app

# Create non-root user
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001

# Copy package files
COPY package*.json ./

# `npm ci --omit=dev` replaces `npm install --only=production`: same intent,
# but resolved from the lockfile. (`--only=production` is also deprecated.)
RUN npm ci --omit=dev && npm cache clean --force

# Release hygiene: take every published Alpine security fix at build time (the
# digest-pinned base lags), then drop the npm CLI the base image bundles. The
# runtime only runs `node dist/index.js`; the bundled npm carried HIGH/CRITICAL
# advisories in its own dependency tree (tar, glob, minimatch, sigstore, ...)
# that no app dependency upgrade can reach.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

# Copy built files from builder
COPY --from=builder /app/dist ./dist

# Create signing keys directory (for attestation Ed25519 keypair)
RUN mkdir -p /data/keys && chown -R nodejs:nodejs /data

# Set ownership
RUN chown -R nodejs:nodejs /app

# Switch to non-root user
USER nodejs

# Expose port
EXPOSE 4000

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:4000/health || exit 1

# Start server
CMD ["node", "dist/index.js"]
