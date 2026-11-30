#!/usr/bin/env bash
#
# LEGACY — NOT A PRODUCT TRANSPORT SINCE 0.2.2.
# The supported way to run the AI stages on a Claude subscription is the `llm-runner`
# container (docs/AI-TRANSPORTS.md), which needs nothing from the host. This script
# is macOS-only, is tied to one machine's paths and login keychain, and pins a CLI
# build other than 2.1.325, the one the bridge's isolation flags are now measured
# against. It is kept for reference and is not installed, documented or tested as
# part of the product. Do not point a shipped compose file at it.
#
# Install the `claude -p` bridge (scripts/claude-bridge.mjs) as a launchd user agent,
# so it survives a reboot instead of dying with the terminal that started it.
# PRD §4.3 / §10 item 3.
#
# WHY A GENERATOR AND NOT A COMMITTED PLIST. A plist needs absolute paths — launchd
# gives a job almost no environment, so `node` and `claude` must both be resolved here
# and written out in full. Those paths are per-machine (`/opt/homebrew` vs `/usr/local`,
# `~/.local/bin` vs a Homebrew cask), so a committed plist would be one operator's
# machine hardcoded into the repo. This resolves them at install time instead.
#
# WHY A USER AGENT (`gui/$UID`) AND NOT A DAEMON. The bridge spawns `claude`, which
# authenticates against the operator's login keychain on their Claude Code subscription.
# A LaunchDaemon runs outside the GUI login session and cannot reach that keychain, so
# every request would fail auth. It must be a LaunchAgent in the user's session.
#
# Idempotent: re-running replaces the job in place.
#
# Usage:  scripts/install-claude-bridge-launchd.sh            # install / reinstall
#         scripts/install-claude-bridge-launchd.sh --uninstall
set -euo pipefail

echo "install-claude-bridge-launchd.sh: LEGACY host bridge, not a supported transport since 0.2.2 — see docs/AI-TRANSPORTS.md (llm-runner)." >&2

LABEL="com.codehardener.claude-bridge"
PLIST="${HOME}/Library/LaunchAgents/${LABEL}.plist"
DOMAIN="gui/$(id -u)"
PORT="${CLAUDE_BRIDGE_PORT:-7010}"
TOKEN_FILE="${HOME}/.claude/bridge/token"
LOG_DIR="${HOME}/Library/Logs"

# ── the CLI build the containment controls were MEASURED against ─────────────────────
#
# §4 process ruling, 2026-08-17. This is a HAND-WRITTEN constant, not a reading: the
# installer must never execute the host CLI (INC-A forbids host-CLI execution paths
# outside the sanctioned spawner, and a first attempt at exactly this was caught by
# that guard). Written out here so the pin means MEASURED rather than merely INSTALLED
# — trust-on-first-use records whatever binary happens to be present, which is a
# strictly weaker claim than "the CR-03 / F-4 / SEC-016 / SEC-018 measurements were
# taken against this build".
#
# TO MOVE IT: re-run the CISO measurement against the new build, then edit this line.
# That edit is the review checkpoint and it is supposed to be deliberate. There is no
# environment override, on purpose — an env var would let the pin move without a diff.
MEASURED_CLAUDE_VERSION="2.1.233 (Claude Code)"

# The bridge's own settings/config root. NOT the operator's ~/.claude.
#
# Q27 blocker 3. `--setting-sources user` resolves against CLAUDE_CONFIG_DIR, so with
# this unset the bridge's child sessions read the OPERATOR'S configuration — on this
# workstation, 32 plugins' worth of third-party instruction surface. It was added to
# the INSTALLED plist by hand on 2026-08-17 and was missing from this generator, which
# meant a re-run of this script would silently regenerate a plist WITHOUT it and revert
# the posture with every existing test still green. The repo is the source of truth;
# this is that fact written down.
BRIDGE_CONFIG_DIR="${HOME}/.claude-bridge-config"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRIDGE_JS="${REPO_ROOT}/scripts/claude-bridge.mjs"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# ── uninstall ────────────────────────────────────────────────────────────────────────
if [[ "${1:-}" == "--uninstall" ]]; then
  launchctl bootout "${DOMAIN}/${LABEL}" 2>/dev/null || true
  rm -f "${PLIST}"
  printf 'removed %s\n' "${LABEL}"
  printf 'NOTE: %s was left in place. Delete it to rotate the bridge token.\n' "${TOKEN_FILE}"
  exit 0
fi

# ── resolve the two binaries launchd will not find on its own ────────────────────────
NODE_BIN="$(command -v node || true)"
[[ -x "${NODE_BIN}" ]] || die "node not found on PATH; launchd needs an absolute path to it"

# ── CLAUDE_BIN: THE VERSIONED TARGET, NOT THE SYMLINK ────────────────────────────────
#
# REVERSED on 2026-08-17 (§4 process ruling). This block previously resolved to the
# `~/.local/bin/claude` SYMLINK on purpose, reasoning that pinning to a version would
# tie the job to whatever was installed that day. That reasoning was backwards once the
# version pin became fail-closed: the CLI auto-updater repoints that symlink in the
# BACKGROUND, so a long-running bridge would keep spawning a binary that CHANGED UNDER
# IT, mid-session, with the startup version probe's answer already minutes stale. The
# controls are measured against a BUILD, so the job must be bound to a build.
#
# Resolving here also means an update is a LOUD failure at the next (re)install —
# the version guard below refuses, naming both versions — rather than a silent swap.
CLAUDE_LINK="$(command -v claude || true)"
[[ -x "${CLAUDE_LINK}" ]] || die "claude not found on PATH; the bridge has nothing to spawn"

# `command -v` resolves a path, it does not execute — INC-A's rule is about EXECUTION,
# and so is this: `readlink` reads the filesystem and never runs the binary.
if CLAUDE_BIN="$(readlink -f "${CLAUDE_LINK}" 2>/dev/null)" && [[ -x "${CLAUDE_BIN}" ]]; then
  :
else
  # Not every install layout is a symlink into a versions/ tree (a Homebrew cask, for
  # one). Falling back to the resolved-as-found path keeps this script portable; the
  # guard below then simply has nothing to compare and says so.
  CLAUDE_BIN="${CLAUDE_LINK}"
fi

# ── bind the job to the MEASURED build, not to today's ───────────────────────────────
#
# The versioned installs are named for their version
# (`~/.local/share/claude/versions/2.1.233`), so the basename IS the reading — no
# execution, so INC-A's containment guard is untouched.
#
# THIS IS NOT THEORETICAL. On 2026-08-17 the auto-updater moved this symlink from
# 2.1.233 to 2.1.234 in the middle of a working session, four minutes after the build
# was last inspected. So resolving the symlink is necessary and NOT sufficient: it
# stops the binary changing under a RUNNING bridge, and does nothing about an install
# performed the minute after an update. Pinning to the measured version closes both.
MEASURED_VERSION_NUMBER="${MEASURED_CLAUDE_VERSION%% *}"
CLAUDE_VERSION_ON_DISK="$(basename "${CLAUDE_BIN}")"
if [[ "${CLAUDE_VERSION_ON_DISK}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  if [[ "${CLAUDE_VERSION_ON_DISK}" != "${MEASURED_VERSION_NUMBER}" ]]; then
    CANDIDATE="$(dirname "${CLAUDE_BIN}")/${MEASURED_VERSION_NUMBER}"
    if [[ -x "${CANDIDATE}" ]]; then
      # The updater moved on; the measured build is still on disk. Use it, and SAY SO
      # — a silent downgrade would be its own kind of drift.
      printf 'note: PATH claude is %s, but the containment controls were measured against\n' "${CLAUDE_VERSION_ON_DISK}" >&2
      printf '      %s. Pinning this job to the MEASURED build:\n' "${MEASURED_VERSION_NUMBER}" >&2
      printf '        %s\n' "${CANDIDATE}" >&2
      printf '      Re-measure and update MEASURED_CLAUDE_VERSION to adopt %s.\n' "${CLAUDE_VERSION_ON_DISK}" >&2
      CLAUDE_BIN="${CANDIDATE}"
    else
      die "the measured claude build (${MEASURED_VERSION_NUMBER}) is no longer on disk.
     PATH claude resolves to ${CLAUDE_VERSION_ON_DISK} (${CLAUDE_BIN}).
     This is REQ-SB-SEC-023 doing its job, not a broken installer: the CR-03 / F-4 /
     SEC-016 / SEC-018 controls were measured against ${MEASURED_VERSION_NUMBER} and
     nothing has measured ${CLAUDE_VERSION_ON_DISK}. Re-run the CISO measurement, then
     update MEASURED_CLAUDE_VERSION at the top of this script.
     Do NOT set CLAUDE_BRIDGE_VERSION_MODE=warn to get past this — that escape hatch
     was removed on 2026-08-17 for exactly this situation."
    fi
  fi
else
  printf 'note: %s is not a versioned install path, so the build could not be read from\n' "${CLAUDE_BIN}" >&2
  printf '      disk and this job is bound to whatever that path becomes. The bridge\n' >&2
  printf '      still refuses at startup if it does not report "%s".\n' "${MEASURED_CLAUDE_VERSION}" >&2
fi

[[ -f "${BRIDGE_JS}" ]] || die "bridge script not found at ${BRIDGE_JS}"


# The token file is bind-mounted into the containers by docker-compose.yml. The bridge
# creates it, but the DIRECTORY has to exist first or startup fails with ENOENT.
mkdir -p "$(dirname "${TOKEN_FILE}")"
chmod 700 "$(dirname "${TOKEN_FILE}")"
mkdir -p "${LOG_DIR}"

# The bridge's config root must EXIST before the first spawn, or the CLI resolves
# CLAUDE_CONFIG_DIR to a missing path and its behaviour is its own to decide — which is
# precisely the ambiguity this variable was set to remove. Created empty and 0700: an
# empty config is the intended state, and it is what makes the session carry none of
# the operator's plugins, agents, skills or settings.
mkdir -p "${BRIDGE_CONFIG_DIR}"
chmod 700 "${BRIDGE_CONFIG_DIR}"

# ── refuse to fight an operator-run bridge for the port ──────────────────────────────
# Without this the job would crash-loop on EADDRINUSE, and launchd's throttle turns that
# into a job that looks installed and is simply never up.
if EXISTING_PID="$(lsof -nP -iTCP:"${PORT}" -sTCP:LISTEN -t 2>/dev/null)" && [[ -n "${EXISTING_PID}" ]]; then
  # Our own previously-installed job is fine — we are about to replace it.
  if ! launchctl print "${DOMAIN}/${LABEL}" 2>/dev/null | grep -q "pid = ${EXISTING_PID}"; then
    die "port ${PORT} is already held by pid ${EXISTING_PID} ($(ps -o comm= -p "${EXISTING_PID}" 2>/dev/null || echo unknown)).
     That is most likely a hand-started \`node scripts/claude-bridge.mjs\`. Stop it first:
       kill ${EXISTING_PID}"
  fi
fi

# ── write the plist ──────────────────────────────────────────────────────────────────
# WorkingDirectory is /tmp on purpose. The bridge always spawns `claude` in a fresh
# mkdtemp dir, so its own cwd is never inherited — but leaving it at the repo root would
# mean a job whose cwd contains a `.claude/` tree, which is the exact shape of the CR-03
# vector. Neutral by construction costs nothing.
cat > "${PLIST}" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LABEL}</string>

    <key>ProgramArguments</key>
    <array>
        <string>${NODE_BIN}</string>
        <string>${BRIDGE_JS}</string>
    </array>

    <key>WorkingDirectory</key>
    <string>/tmp</string>

    <key>EnvironmentVariables</key>
    <dict>
        <key>HOME</key>
        <string>${HOME}</string>
        <!--
          PATH resolves through the SYMLINK's directory (~/.local/bin), deliberately,
          while CLAUDE_BIN below is the VERSIONED target. The versions/ directory holds
          every retained build side by side, and putting it on PATH would expose all of
          them by name. Nothing in the bridge resolves the CLI from PATH anyway — it
          spawns CLAUDE_BIN — so this entry exists only so child tooling has a sane
          PATH, and the narrower directory is the right one for that.

          NO BACKTICKS: this heredoc is UNQUOTED, so a backtick pair here is command
          substitution and EXECUTES at install time. A draft of this very comment
          quoted the binary name in backticks, which would have run the host CLI from
          the installer — the exact thing INC-A forbids. T-A1 caught it. Again.
        -->
        <key>PATH</key>
        <string>$(dirname "${NODE_BIN}"):$(dirname "${CLAUDE_LINK}"):/usr/bin:/bin:/usr/sbin:/sbin</string>
        <!--
          THE VERSIONED BINARY, not the ~/.local/bin symlink. The auto-updater rewrites
          that symlink in the background — measured doing exactly that on 2026-08-17,
          2.1.233 -> 2.1.234, mid-session — and a job bound to it would silently start
          spawning an unmeasured build on its next request. See the resolution block
          above for how this path is chosen.
        -->
        <key>CLAUDE_BIN</key>
        <string>${CLAUDE_BIN}</string>
        <!--
          Q27 blocker 3 — the bridge's OWN config root, not the operator's ~/.claude.

          The --setting-sources user flag resolves user settings against CLAUDE_CONFIG_DIR.
          With this unset the bridge's child sessions load the operator's real
          configuration: on the workstation this was found on, 32 plugins of
          third-party instruction surface, inside a session whose entire design premise
          is that it carries none.

          This lived ONLY in the hand-edited installed plist until 2026-08-17. A re-run
          of this script would have regenerated a plist without it and reverted the
          posture with every test still green — which is why it is here now. The repo
          is the source of truth; a control that exists only on one machine is not a
          control, it is a coincidence.
        -->
        <key>CLAUDE_CONFIG_DIR</key>
        <string>${BRIDGE_CONFIG_DIR}</string>
        <key>CLAUDE_BRIDGE_PORT</key>
        <string>${PORT}</string>
        <key>CLAUDE_BRIDGE_TOKEN_FILE</key>
        <string>${TOKEN_FILE}</string>
        <!--
          REQ-SB-SEC-023 — the pin, ARMED and FAIL-CLOSED, against the MEASURED build.

          It shipped code-complete and unset, so the bridge logged
          "(UNPINNED — set CLAUDE_BRIDGE_EXPECTED_VERSION)" and CLI drift was
          invisible. That left REQ-SB-SEC-019's revival condition 1 — a release
          that changes what the CR-03 controls mean — undetectable.

          Trust-on-first-use then armed it, but TOFU records what is INSTALLED. That
          is the weaker claim, and on 2026-08-14 it silently ADOPTED 2.1.233 — a build
          nothing had measured — so no drift warning ever fired and the pin read as
          healthy while attesting to nothing. Setting the value here makes the pin mean
          MEASURED: this string changes only when a human re-runs the threat model.

          The installer still does NOT invoke the CLI. INC-A forbids host-CLI execution
          paths outside the sanctioned spawner, and a first attempt at this DID add one
          here; that guard caught it. This is a hand-written constant plus a filesystem
          read of the versioned install path, never an execution.

          NOTE: this heredoc is UNQUOTED, so backticks inside it are command
          substitution and would EXECUTE at install time. A draft of this very
          comment wrote the binary name in backticks; INC-A's guard caught that
          too. Do not use backticks anywhere in this plist body.

          CLAUDE_BRIDGE_VERSION_MODE=warn WAS SET HERE AND HAS BEEN REMOVED (§4 process
          ruling, 2026-08-17). Its argument was availability: the CLI auto-updates, and
          refusal turns that into an outage. That argument is now answered by pinning
          CLAUDE_BIN to the measured versioned binary instead of the moving symlink —
          a background update no longer changes what this job spawns, so it no longer
          needs an escape hatch that serves traffic on an unmeasured build while
          announcing it in a log nobody reads. Absence here means REFUSE, which is the
          bridge's default whenever a pin is set.
        -->
        <key>CLAUDE_BRIDGE_EXPECTED_VERSION</key>
        <string>${MEASURED_CLAUDE_VERSION}</string>
    </dict>

    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <!-- launchd's floor is 10s anyway; stating it makes a crash-loop legible in the log
         rather than looking like a job that silently never starts. -->
    <key>ThrottleInterval</key>
    <integer>10</integer>

    <key>StandardOutPath</key>
    <string>${LOG_DIR}/${LABEL}.out.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/${LABEL}.err.log</string>
</dict>
</plist>
PLIST_EOF

plutil -lint "${PLIST}" >/dev/null || die "generated plist is malformed: ${PLIST}"

# ── (re)load ─────────────────────────────────────────────────────────────────────────
launchctl bootout "${DOMAIN}/${LABEL}" 2>/dev/null || true
launchctl bootstrap "${DOMAIN}" "${PLIST}"
launchctl enable "${DOMAIN}/${LABEL}"

# ── verify it is actually serving, not merely "loaded" ───────────────────────────────
# `launchctl print` reporting the job is not evidence: it says so during a crash-loop too.
# `/health` sits behind the auth gate (INC-N). `curl -fsS` fails closed on the 401
# an unauthenticated probe now gets, so the probe presents the token — which makes
# this a genuine end-to-end auth check at install time rather than a liveness ping.
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 -H "Authorization: Bearer $(cat "${TOKEN_FILE}" 2>/dev/null)" \
       "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    printf '%s is up: ' "${LABEL}"
    curl -fsS -H "Authorization: Bearer $(cat "${TOKEN_FILE}" 2>/dev/null)" \
      "http://127.0.0.1:${PORT}/health"; printf '\n'
    printf '  node        %s\n' "${NODE_BIN}"
    printf '  claude      %s (pinned; PATH symlink %s)\n' "${CLAUDE_BIN}" "${CLAUDE_LINK}"
    printf '  version pin %s (fail-closed; no warn mode)\n' "${MEASURED_CLAUDE_VERSION}"
    printf '  config dir  %s (%s)\n' "${BRIDGE_CONFIG_DIR}" "$(stat -f '%Sp' "${BRIDGE_CONFIG_DIR}")"
    printf '  token file  %s (%s)\n' "${TOKEN_FILE}" "$(stat -f '%Sp' "${TOKEN_FILE}")"
    printf '  logs        %s/%s.{out,err}.log\n' "${LOG_DIR}" "${LABEL}"
    exit 0
  fi
  sleep 1
done

printf 'error: %s did not answer /health on port %s within 30s.\n' "${LABEL}" "${PORT}" >&2
printf 'last 20 lines of %s/%s.err.log:\n' "${LOG_DIR}" "${LABEL}" >&2
tail -20 "${LOG_DIR}/${LABEL}.err.log" >&2 2>/dev/null || printf '  (no error log)\n' >&2
exit 1
