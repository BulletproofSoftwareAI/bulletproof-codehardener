# Code Hardener — llm-runner
#
# The optional "subscription route" for the AI stages (docs/AI-TRANSPORTS.md).
# This image holds two things and nothing else:
#
#   1. the Claude Code CLI, exactly as Anthropic publishes it, at one pinned
#      version, with its checksum verified against Anthropic's release manifest;
#   2. scripts/claude-bridge.mjs, the small authenticated HTTP service the scanner
#      already speaks to (bearer token + HMAC + single-use nonce).
#
# It is OFF by default. It runs only when an operator starts the `llm-runner`
# compose profile on a machine they host themselves and gives THIS container their
# own Claude credential. The image contains no credential and the build needs none.
#
# Build context is the repository root; llm-runner/Dockerfile.dockerignore keeps
# everything except the two paths copied below out of it.

# Base image pinned by digest, like backend/Dockerfile (same reasoning: a tag is
# republished, a digest is not; Renovate bumps it). Debian slim rather than the
# alpine base the other images use, because the CLI was measured on glibc: the
# installed binary links only libc, librt, libpthread, libdl and libm. Digest =
# multi-arch OCI index for node:22.23.5-bookworm-slim, Docker Hub 2026-11-19.
FROM node:22.23.5-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee

# The CLI version every isolation control in claude-bridge.mjs was measured against.
# Changing it means re-running the init-frame probe (docs/AI-TRANSPORTS.md, "Moving
# the CLI pin") and updating both checksums from
#   https://downloads.claude.ai/claude-code-releases/<version>/manifest.json
# (platforms linux-x64 and linux-arm64). A version/checksum mismatch fails the build.
#
# WHERE THE TWO VALUES BELOW COME FROM. `platforms["linux-x64"].checksum` and
# `platforms["linux-arm64"].checksum` (the glibc builds; this is a Debian image) of
# that manifest for 2.1.325. Anthropic signs the manifest
# (https://code.claude.com/docs/en/setup, "Verify the manifest signature"); on
# 2026-11-14 `gpg --verify manifest.json.sig manifest.json` reported a good signature
# from key 31DD DE24 DDFA B679 F42D 7BD2 BAA9 29FF 1A7E CACE, the fingerprint that
# page lists. To re-derive them, follow that page for the version below and read the
# two fields. The values are ARGs so a bump is one place; passing a different
# CLAUDE_CODE_VERSION without both matching checksums fails at `sha256sum -c`.
ARG CLAUDE_CODE_VERSION=2.1.325
ARG CLAUDE_CODE_SHA256_AMD64=0dc4f4a9a165fc60746d7ae8489712e5fc352f1e7ad4eb22e7141bd0812eb0cf
ARG CLAUDE_CODE_SHA256_ARM64=7b6e484b1989a5a14a4b354709ccc8672518a3ec5b9ccd7981fc6254327fde67

# DISABLE_UPDATES blocks every update path, including a manual `claude update`
# ("Use this when you distribute Claude Code through your own channels and need
# users to stay on the version you provide", https://code.claude.com/docs/en/setup).
# The install directory is root-owned and the root filesystem is mounted read-only
# at run time, so the binary cannot be replaced either way.
ENV DISABLE_AUTOUPDATER=1 \
    DISABLE_UPDATES=1

# Installed from npm, an install method Anthropic documents
# (https://code.claude.com/docs/en/setup), here at one exact version instead of a
# tag. npm pulls the native binary in as a per-platform optional dependency; it
# is not rebuilt, patched or wrapped here. The checksum line is what makes
# "unmodified" a checked fact instead of a claim.
#
# npm itself is removed once the CLI is installed. Nothing in this image runs it:
# the bridge only spawns the `claude` binary, and the root filesystem is read-only
# at run time. The npm the node image bundles (10.9.9 on node 22.23.5) carries 10
# HIGH advisories in its own dependencies (brace-expansion, ip-address, pacote,
# picomatch, sigstore; image-risk 2026-11-20), so keeping it would only ship them.
RUN set -eu; \
    npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"; \
    npm cache clean --force; \
    bin="$(readlink -f "$(command -v claude)")"; \
    case "$(dpkg --print-architecture)" in \
      amd64) want="${CLAUDE_CODE_SHA256_AMD64}" ;; \
      arm64) want="${CLAUDE_CODE_SHA256_ARM64}" ;; \
      *) echo "llm-runner: unsupported architecture $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    echo "${want}  ${bin}" | sha256sum -c -; \
    claude --version | grep -F "${CLAUDE_CODE_VERSION}"; \
    rm -r /usr/local/lib/node_modules/npm /root/.npm; \
    rm /usr/local/bin/npm /usr/local/bin/npx; \
    hash -r; \
    if test -e /usr/local/bin/npm || test -e /usr/local/bin/npx \
       || test -e /usr/local/lib/node_modules/npm || command -v npm || command -v npx; then \
      echo "llm-runner: npm is still present" >&2; exit 1; \
    fi; \
    claude --version | grep -F "${CLAUDE_CODE_VERSION}"

# /opt/llm-runner/llm-runner-image is an empty MARKER file. The bridge honours
# LLM_RUNNER_CONTAINER=1 (listen on every interface) only when this file sits beside
# it, so the variable alone, set on some host by mistake, makes it refuse to start.
#
# uid/gid 1001 ON PURPOSE: it is the `scanner` user's uid in Dockerfile.scanner. The
# bridge writes its bearer token and HMAC key 0600 into a volume the scanner mounts
# read-only, so the two processes must be the same uid for the scanner to read them
# without the files becoming group- or world-readable.
RUN groupadd --gid 1001 runner \
 && useradd --uid 1001 --gid 1001 --create-home --home-dir /home/runner --shell /usr/sbin/nologin runner \
 && mkdir -p /run/claude-bridge /var/lib/llm-runner /opt/llm-runner \
 && : > /opt/llm-runner/llm-runner-image && chmod 0444 /opt/llm-runner/llm-runner-image \
 && chown 1001:1001 /run/claude-bridge /var/lib/llm-runner \
 && chmod 0700 /run/claude-bridge /var/lib/llm-runner

COPY --chmod=0444 scripts/claude-bridge.mjs /opt/llm-runner/claude-bridge.mjs
COPY --chmod=0444 llm-runner/healthcheck.mjs /opt/llm-runner/healthcheck.mjs

# LLM_RUNNER_CONTAINER=1 selects the bridge's container mode (listen on the
# container's own interfaces instead of loopback; container wording in messages).
# CLAUDE_BRIDGE_EXPECTED_VERSION arms the version pin: the bridge refuses to start
# if the CLI it finds is not the one this image was built with.
# CLAUDE_CONFIG_DIR points the CLI's own state at the tmpfs, so nothing it writes
# outlives the container and the image's home directory can stay read-only.
# The last three are the CLI's switches for telemetry, error reporting and other
# non-essential traffic, set as the default an operator would expect of a scanner.
# This project has NOT measured what the CLI contacts with or without them
# (docs/AI-TRANSPORTS.md, "Not verified").
ENV LLM_RUNNER_CONTAINER=1 \
    CLAUDE_BRIDGE_PORT=7010 \
    CLAUDE_BRIDGE_TOKEN_FILE=/run/claude-bridge/token \
    CLAUDE_BRIDGE_HMAC_KEY_FILE=/run/claude-bridge/hmac-key \
    CLAUDE_BRIDGE_AUDIT_DIR=/var/lib/llm-runner \
    CLAUDE_BRIDGE_EXPECTED_VERSION=${CLAUDE_CODE_VERSION} \
    CLAUDE_CONFIG_DIR=/tmp/claude-config \
    HOME=/home/runner \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

USER 1001:1001
WORKDIR /tmp
EXPOSE 7010

# Authenticated, like every other route: the probe reads the bearer token the bridge
# wrote and never prints it.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "/opt/llm-runner/healthcheck.mjs"]

ENTRYPOINT ["node", "/opt/llm-runner/claude-bridge.mjs"]
