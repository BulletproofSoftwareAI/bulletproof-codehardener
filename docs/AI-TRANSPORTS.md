# AI transports: how the AI stages reach Claude

The AI stages (`llm-threatmodel`, `llm-vuln-scan`, `llm-triage`, `llm-patch` and LLM
finding verification) need a way to call Claude. Code Hardener ships two, and turns
**neither** on. You choose one, and you supply your own credential for it.

| | Route A: API key | Route B: `llm-runner` |
|---|---|---|
| Credential | Your Anthropic API key | Your own Claude subscription sign-in |
| Where it runs | Inside the `scanner` container, calling `api.anthropic.com` | A separate, optional container holding the Claude Code CLI |
| Who it is for | Any install | **An install you host yourself, for your own use** (see [Terms](#terms-read-before-choosing-route-b)) |
| Billed to | That API key | That subscription |
| What the model can read | The prompt, plus files it opens through three read-only tools | The prompt only (no file tools) |

Three settings control this. On a fresh install with none of them set, all three are
empty and no AI stage runs.

| Setting | Meaning |
|---|---|
| `LLM_TRANSPORT` | **Your choice**: `api-key` or `runner`. Nothing runs until you set it. |
| `ANTHROPIC_API_KEY` | Route A is configured when this has a value. |
| `CLAUDE_BRIDGE_URL` | Route B is configured when this has a value (`http://llm-runner:7010`). |

The rule, in full (`backend/src/services/scanners/llm-transport.ts`, `decideLlmTransport`):

1. A route is used only when `LLM_TRANSPORT` names it **and** that route is configured.
2. If `LLM_TRANSPORT` names a route that is not configured, the AI stages do not run.
   The other route is **not** used as a fallback.
3. If `LLM_TRANSPORT` is empty, the AI stages do not run, whatever credentials are
   present. A key or runner URL that is merely present is never used on its own. The
   scan says so: "An AI transport is configured but none is chosen", and names the
   setting.
4. If nothing is configured and nothing is chosen, the AI stages do not run.

**Compose reads your shell as well as `.env`.** Docker Compose fills these variables from
the environment of the shell you run it in, and that takes precedence over the `.env`
file. So if `ANTHROPIC_API_KEY` is exported in your shell for some other tool, it reaches
the `backend` and `scanner` containers even though your `.env` does not mention it. That
is why rule 3 exists: such a key is passed in but is not used, because you have not
set `LLM_TRANSPORT`. If you do not want it in the containers at all, unset it in that
shell before running `docker compose`. The same applies to `CLAUDE_CODE_OAUTH_TOKEN`
and the `llm-runner` container.

Any other value of `LLM_TRANSPORT` stops the backend and scanner at start-up with an
error naming the variable.

**Docker Compose only in 0.2.2.** Both routes are wired in `docker-compose.yml` and
nowhere else. **A Helm / Kubernetes install has no AI stages in 0.2.2**: the chart
carries none of these settings and no `llm-runner`, so on Kubernetes every AI stage
reports "No AI Transport Configured" whatever you set. The same is true of
`docker-compose.prod.yml` (the external-database variant), which does not pass these
settings to the scanner either. Use `docker-compose.yml` if you need the AI stages.

Two more conditions apply on either route, unchanged from earlier releases: the project
must opt in (`llm_analysis_enabled`, default off; the consent control shown at project
creation), and the scan must use the `deep` or `full` profile.

## Enable route A (API key)

1. In `.env`, set:

   ```
   ANTHROPIC_API_KEY=<your key>
   LLM_TRANSPORT=api-key
   ```

2. `docker compose up -d` (this recreates `backend` and `scanner` with the new value).

The key is passed to `backend` and `scanner` exactly as you set it. No other service
receives it.

## Enable route B (`llm-runner`)

You need a Claude Pro, Max, Ultra, Team or Enterprise plan, and Claude Code installed
on any machine that has a browser (it does not have to be the Docker host).

1. On that machine, run `claude setup-token`. It opens the normal Claude sign-in in
   your browser and then prints a token in the terminal. It does not save the token
   anywhere. Anthropic documents the token as valid for one year.
2. On the Docker host, in `.env`, set:

   ```
   CLAUDE_CODE_OAUTH_TOKEN=<the token that was printed>
   CLAUDE_BRIDGE_URL=http://llm-runner:7010
   LLM_TRANSPORT=runner
   ```

3. Start the stack with the runner's profile:

   ```
   docker compose --profile llm-runner up -d --build
   ```

   The first build downloads the Claude Code CLI from npm (the image is about 890 MB).

Nothing else is needed. The runner creates the two secrets it shares with the scanner
(a bearer token and a request-signing key) on its first start, in a Docker volume that
the scanner mounts read-only. You never see or copy them.

To stop using route B: remove the three lines from `.env`, then
`docker compose --profile llm-runner stop llm-runner` and `docker compose up -d`.

### Where your sign-in token goes

- `docker-compose.yml` declares `CLAUDE_CODE_OAUTH_TOKEN` on the `llm-runner` service
  only, with no value: Compose copies it from your `.env` file, or from the shell you run
  Compose in if it is exported there (the shell wins). `backend`,
  `scanner`, the database and every other service do not receive it.
- The bridge process inside `llm-runner` does not read it. It starts the CLI with its
  own environment unchanged, and the CLI uses it to sign in to Anthropic.
- Code Hardener does not write it to the database, to a log or to the audit file, and
  never sends it anywhere.
- It does sit in two places you control: your `.env` file, and the environment of the
  running `llm-runner` container, where anyone who can run `docker inspect` on that host
  can read it. Protect both as you would any credential.

The CLI's other sign-in methods are not removed or blocked. `CLAUDE_CODE_OAUTH_TOKEN`
is simply the one the shipped compose file passes through. If you prefer another method
the CLI supports, give its variables to the `llm-runner` service in a compose override
file; the CLI's own documented precedence then decides which one it uses.

## Terms: read before choosing route B

Route B runs Anthropic's Claude Code CLI, unmodified, signed in as **you**. Whether
that use is acceptable is governed by Anthropic's terms, not by this project. Read
Anthropic's own page before you enable it:
<https://code.claude.com/docs/en/legal-and-compliance>

What this project does to stay inside what that page describes, as we read it on
2026-11-14:

- The CLI is installed as Anthropic publishes it and is not patched, wrapped or
  rebuilt. The image build checks the binary's SHA-256 against Anthropic's release
  manifest for the pinned version.
- No sign-in method built into the CLI is removed, disabled or restricted.
- You sign in through Anthropic's own flow (`claude setup-token`). Code Hardener never
  shows a Claude login, and never collects, stores or forwards your credential.
- Each operator uses their own credential. Nothing is resold, pooled or shared.

What you must not do with route B:

- **Do not use it for a hosted or multi-tenant service**, or to run scans for other
  people on your subscription. That page says developers building products or services
  should use API key authentication, and that routing requests through subscription
  credentials on behalf of users is not permitted. Use route A for anything that is not
  your own self-hosted install.
- That page also says subscription usage limits "assume ordinary, individual usage".
  A `deep` scan makes many model calls. Whether that fits your plan is between you and
  Anthropic.

This is our reading, not legal advice, and Anthropic can change its terms. If you are
unsure, use route A, or ask Anthropic (the page links to their sales contact for
questions about permitted authentication methods).

## What leaves your machine

On either route, nothing is sent unless the project has opted in.

- **Route B**: the prompt only. That is instructions, file paths, line numbers, CWE ids,
  scanner titles and descriptions, and the code-analysis summary. The runner is given no
  file tools, no source mount and no scan volume, so the model cannot open your files.
  "No file contents" is not "nothing derived from source": scanner descriptions can quote
  fragments of a cited line.
- **Route A**: the same prompt, **plus the contents of every file the model reads**
  through the read-only `read_file`, `list_files` and `grep` tools. Secret redaction is
  applied to that tool output; it is pattern-based and best-effort.

The destination is Anthropic in both cases, under your account. What Anthropic retains
is governed by your agreement with them. Full statement: `SECURITY.md` §8.3 and §8.4.

The runner keeps one file of its own, an audit log in the `llm_runner_audit` volume.
It records one line of metadata per request (such as the outcome, the exit code and the
fixed argument list) and never a prompt or an answer.

## Repository code and the scanner's credentials

Read this if you set `CODEHARDENER_RUN_REPO_CODE=1` (off by default), which lets Code
Hardener run the scanned repository's own install scripts, tests and build.

Until this release that code ran as the scanner's own user, in the scanner container, and
could take both AI credentials: `ANTHROPIC_API_KEY` from the scanner process's environment
through `/proc` (route A), and the two files the scanner uses to call the runner (route B).
Earlier text here said so and told you not to combine the setting with an AI route.

That is closed. Repository code now runs in a separate container, `repo-runner`, and never
in the scanner:

- `repo-runner` has neither credential. Its environment holds no key, token or password
  (it refuses to start if a variable with such a name is set), and it does not mount the
  `llm_runner_auth` volume, so the bearer token and signing key files do not exist there.
- It is not on the network `llm-runner` is on, nor on the one the database, Redis and the
  backend are on. Its only network is internal (no route out); the one way out is a proxy
  that forwards to package indexes and to hosts you list in `REPO_CODE_EGRESS_ALLOW`.
- The scanner process, which holds the credentials, is in another container: its `/proc`
  is not visible from `repo-runner`.

Measured on 2026-11-15 in a throwaway stack with invented values in every secret: the
same test code that read the API key, the database password and the runner files when it
ran in the scanner read none of them from `repo-runner` (table in `CHANGELOG.md`, 0.2.2;
design in `docs/security/repo-code-isolation.md`).

What this means for you:

- Start the container with `docker compose --profile repo-code up -d --build`. If it is
  not running, the scanners that run repository code report
  `skipped: repository code runs only in the repo-runner, which is not available`
  (`repo_code_isolation_unavailable`). They never fall back to the scanner container.
- `docker-compose.yml` only. With `docker-compose.prod.yml` or the Helm chart the setting
  has no runner to use, and those scanners report the same skip.
- Do not add `llm-runner`, `api.anthropic.com` or any address of this stack to
  `REPO_CODE_EGRESS_ALLOW`.
- Without `CODEHARDENER_RUN_REPO_CODE=1` nothing changes: the scanner does not run
  repository code by design. A scanner tool that a hostile repository tricks into running
  code still runs in the scanner container, with the reach described in the README
  ("Known limits of the guardrail"). The separate container covers the steps that are
  meant to run repository code, not a bug in a tool that is not.

## How to check it is working

A scan's Scanner Coverage panel reports the state of each AI stage. The skip reasons
you may see:

| Skip reason | Meaning | Fix |
|---|---|---|
| `no_llm_api_key` (shown as "No AI Transport Configured") | Nothing is configured and nothing is chosen. This is the state of a fresh install. | Enable route A or B. |
| `llm_transport_misconfigured` | A key or runner URL is present but `LLM_TRANSPORT` is empty ("configured but none is chosen"), or `LLM_TRANSPORT` names a route that is not configured. | Set `LLM_TRANSPORT` to the route you want, or remove the credential you did not mean to supply. |

Checks for route B, from the directory that holds `docker-compose.yml`:

```
docker compose --profile llm-runner ps llm-runner
```
The status should read `healthy`. The health check is an authenticated request to the
runner; it does not call Anthropic, so `healthy` does not prove you are signed in.

```
docker compose logs llm-runner
```
The first lines should include `claude version: 2.1.325 (Claude Code) (pinned, matches)`
and `claude-bridge listening on http://0.0.0.0:7010`. If your sign-in is missing or not
accepted, each call fails and this log says
`claude CLI is not logged in: the llm-runner container has no usable Claude credential`,
followed by what to do. The same message is returned to the scanner.

```
docker compose exec scanner printenv CLAUDE_CODE_OAUTH_TOKEN
```
This should print nothing: the scanner does not hold your sign-in.

## How the runner is locked down

Declared in `docker-compose.yml` and pinned by
`backend/src/services/scanners/llm-runner-compose.test.ts`:

- Off unless you start the `llm-runner` profile.
- No port is published on the host. The runner is on its own network, `llm_runner`,
  whose only other member is `scanner`. It is not on the main network, so it cannot
  reach the database, the queue or the API, and `n8n` and the dashboard cannot reach it.
- Every request must carry the bearer token, including the health route. A completion
  request must also carry a signature made with the second key and a nonce that has not
  been used before.
- Runs as a non-root user (uid 1001) with a read-only root filesystem, all Linux
  capabilities dropped, `no-new-privileges`, and `/tmp` as its only scratch space.
- One helper, `llm-runner-init`, runs once as root to make the shared secrets volume
  writable by uid 1001. It has no network, a read-only root filesystem, and only the
  `CHOWN` and `FOWNER` capabilities.
- The runner refuses to start if either stored secret is not one it could have
  generated (exactly 64 lowercase hex characters). It says which file, never the
  content. Delete the `llm_runner_auth` volume to have both generated again.
- A request signed before the runner started is refused. The list of used nonces is
  kept in memory only, so without this a request captured just before a restart could
  have been replayed once after it, inside the 60-second timestamp window. Persisting
  the list was the alternative; refusing older requests closes the same window with no
  state to store or corrupt, and costs nothing because the scanner and the runner share
  one host clock.
- `LLM_RUNNER_CONTAINER=1` is what makes the bridge listen on every interface of its
  container instead of loopback. **Never set that variable anywhere else.** The image
  sets it, and the bridge honours it only when the marker file the image creates sits
  beside the script; set on a host by mistake, the bridge refuses to start instead of
  listening on your network. It is not in the compose file or the environment example
  and should not be added to either.
- The runner's log receives the CLI's error output only after masking: the values of
  credential variables the runner holds, anything shaped like a credential, and any
  long unbroken run of letters and digits are replaced before the line is written.
- Each model call runs in a new empty directory, with no tools, no MCP servers, no
  slash commands, no session persistence and no project settings. The bridge checks the
  CLI's own start-up report before it accepts any output: if the CLI reports any plugin,
  MCP server, agent, skill or slash command as loaded, the call is refused. In the runner
  the call is also refused if the report leaves out any of those lists, because the
  pinned CLI is known to include them (in the legacy host mode that is only a warning).

## What was measured, and what was not

Run on 2026-11-14 on Docker Desktop, Apple silicon (`linux/arm64`), with **no Claude
credential present**:

- The image builds for `linux/arm64` (native) and for `linux/amd64` (under emulation,
  `docker buildx build --platform linux/amd64`). On each, the installed CLI reports
  `2.1.325 (Claude Code)` and the build's checksum step passes against the manifest
  entry for that platform. The start-up, request-authentication, isolation, network
  and log checks below were run on both images.
- Building with a different `CLAUDE_CODE_VERSION` and the checksums left as they are
  fails at the checksum step, and no image is produced.
- Anthropic's signature on the 2.1.325 manifest verifies (`gpg --verify`), from the key
  whose fingerprint Anthropic's setup page lists, and the two checksums in the
  Dockerfile equal the manifest's `linux-x64` and `linux-arm64` entries.
- `claude setup-token --help` in the image reads "Set up a long-lived authentication
  token (requires Claude subscription)".
- Started with the flags the compose file declares, the runner becomes healthy as
  uid 1001 on a read-only filesystem and writes its two secrets with mode `0600`.
- From a second container in the scanner's position: `/health` answers 401 without the
  bearer and with a wrong one, and 200 with the right one. A completion request is
  refused (401) with a wrong bearer, a signature made with the wrong key, no signature,
  or a replayed nonce.
- A correctly signed completion request reaches the CLI, the isolation check passes
  (no plugin or MCP server reported), and the request fails with the "not logged
  in" message above.
- A container on a different Docker network cannot resolve or reach the runner.
- Neither shared secret appears in the runner's log or its audit file.
- `docker compose config` with dummy values shows `CLAUDE_CODE_OAUTH_TOKEN` reaching
  `llm-runner` and no other service, and the runner services absent without the profile.

Read, not run (Anthropic's documentation, 2026-11-14):

- `claude setup-token` and `CLAUDE_CODE_OAUTH_TOKEN`, the one-year lifetime, and the
  plans that can use them: <https://code.claude.com/docs/en/authentication>
  ("Generate a long-lived token").
- The terms summarised above: <https://code.claude.com/docs/en/legal-and-compliance>

**Not verified.** Say so if you report a problem in one of these areas:

- **A signed-in run.** No authenticated request was made while building this feature,
  so a complete scan over route B has not been observed with this image. The request
  and answer handling is the same code the earlier host bridge used.
- **`linux/amd64` on real hardware.** The `amd64` image was built and tested under
  emulation on Apple silicon, not on an x86-64 machine.
- **`docker compose up` of the shipped file.** The checks above used `docker run` with
  the same flags, and `docker compose config` to render the file. The stack itself was
  not started with the profile.
- **Memory.** The 4 GB limit on the runner is a starting value, not a measurement.
- **Built-in plugin switch.** CLI 2.1.325 loads several built-in plugins by default.
  The bridge turns them off with one fixed `--settings` argument, found by measurement.
  We did not find that mechanism in Anthropic's documentation for built-in plugins, so
  it may change between CLI versions. If it does, the isolation check refuses every
  call rather than running with a plugin loaded.
- **Telemetry switches.** The image sets `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`
  and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`. What the CLI contacts with or without
  them was not measured.
- **Docker secrets.** Only the environment variable is wired. There is no Docker
  secret path for the sign-in token.
- **Helm / Kubernetes: not supported in 0.2.2**, by decision, not by oversight. See
  "Docker Compose only" near the top of this guide.

## Moving the CLI pin

The runner is pinned to one CLI version because the isolation check was measured
against that version's start-up report.

1. In `llm-runner/Dockerfile`, change `CLAUDE_CODE_VERSION` and both checksums. The
   checksums are the `platforms["linux-x64"].checksum` and
   `platforms["linux-arm64"].checksum` fields of
   `https://downloads.claude.ai/claude-code-releases/<version>/manifest.json`. Verify
   the manifest's signature first, as Anthropic documents under "Verify the manifest
   signature" at <https://code.claude.com/docs/en/setup>: import their release key,
   check its fingerprint against that page, then
   `gpg --verify manifest.json.sig manifest.json`. A version without both matching
   checksums fails the build.
2. Rebuild, start the runner, and send one signed request. With no sign-in it must fail
   with the "not logged in" message. If it fails with `plugins_present` instead, the new
   version loads a built-in plugin the fixed `--settings` argument does not name: add it
   to `BUILTIN_PLUGIN_SETTINGS` in `scripts/claude-bridge.mjs` and to the matching
   constant in `backend/src/services/scanners/claude-bridge.security.test.ts`.
3. Run the backend test suite.

## The earlier host bridge

Through 0.2.1 the only subscription route was a macOS `launchd` job running
`scripts/claude-bridge.mjs` on the host. It depended on one machine's paths and login
keychain and is no longer a product transport. `scripts/install-claude-bridge-launchd.sh`
is kept, marked legacy, and is not supported.
