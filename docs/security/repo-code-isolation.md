# Repository code runs outside the scanner

For an operator who sets `CODEHARDENER_RUN_REPO_CODE=1`, and for an auditor.
Status: implemented in 0.2.2 for Docker Compose (`docker-compose.yml`,
`docker-compose.scanner-extended.yml`). Refused elsewhere (see "Where it is not available").

## 1. The requirement

"Repository code" is anything the scanned repository's author wrote and a scanner
executes: an npm `postinstall`, a test suite, a `conftest.py`, a Makefile, a Gradle
build, a locustfile. The scanners that do this are listed in
`backend/src/services/scanners/repo-code.ts` (`REPO_CODE_SCANNERS`); they are off unless
the operator sets `CODEHARDENER_RUN_REPO_CODE=1`.

Code from a scanned repository must not be able to:

1. read any secret the scanner holds;
2. reach any internal service;
3. change the scan's own results, or another scan's data.

## 2. What it could reach before this change

Until 0.2.1 repository code ran inside the `scanner` container as the scanner's own
user (uid 1001). The container sets no `cap_drop`, no `no-new-privileges` and no
read-only root filesystem; its only hardening is the non-root user and a pids/CPU/memory
limit. Same user, same container, same network means the following were all in reach.

Secrets (read from `docker-compose.yml`, `config/env.ts` and the image):

| Secret | Where the scanner holds it | How repository code got it |
|---|---|---|
| `ANTHROPIC_API_KEY` | process environment | `/proc/<pid>/environ` of the worker (measured) |
| `DB_PASSWORD` (and `DATABASE_URL` when set) | process environment | same |
| `JWT_SECRET` (signs every user session) | process environment | same |
| `INTERNAL_API_KEY` (backend internal API, n8n callbacks) | process environment | same |
| llm-runner bearer token and HMAC key | `/run/claude-bridge/{token,hmac-key}`, 0600, uid 1001 | plain file read (measured) |
| Attestation signing key (Ed25519) | `/app/keys`, 0700, uid 1001, writable | file read, and replace |
| Decrypted DAST login and registry credentials of the scan | worker memory, BullMQ job data in Redis | Redis has no password; `/proc/<pid>/mem` |
| `GITHUB_*`, `STRIPE_*`, `DEFECTDOJO_API_KEY`, `N8N_API_KEY`, `ENCRYPTION_KEY`-style variables, when an operator adds them to the service | process environment | `/proc/<pid>/environ` |
| The operator's whole `LOCAL_CODE_DIR` (default `~/Code`) | mounted read-only at `/host-code` | plain file read |
| Scanner configuration `/configs` | read-only mount | plain file read |

Network (the scanner is on the `codehardener` and `llm_runner` networks, with internet):
`postgres:5432` (with the password above: every project, finding and stored
credential), `redis:6379` (no password: read and inject scan jobs), `backend:4000`
(with `INTERNAL_API_KEY` and a `JWT_SECRET`-signed token: any user), `n8n:5678`,
`llm-runner:7010` (the operator's Claude subscription), the dashboard, any cloud metadata
address, the host's published ports, and the whole internet.

Tampering: `/scan-target` and `/scan-results` are writable by uid 1001, so repository
code could rewrite the files other scanners were about to read and leave a process
behind that changed a later scan (measured in 0.2.0: a planted nuclei config).

## 3. Options evaluated

**a. A second unprivileged user inside the scanner container.** Starting a process as
another uid needs `CAP_SETUID` in the scanner process or a setuid-root helper. The
scanner runs as uid 1001 with no capabilities, so it would need the helper, and a
setuid helper stops working the day the service gets `no-new-privileges` or
`cap_drop: ALL` (which it should). More important: a second uid closes file and `/proc`
reads only. The process is still in the scanner's network namespace, so it still
reaches Redis without a password, Postgres, the backend and llm-runner. Closes
consequence 1 and the file half of 2; does not close the network half of 2, nor 3.
**Rejected as the boundary.** (The idea is used inside the runner, below, where it has
no such conflict.)

**b. User namespaces, bubblewrap or nsjail inside the scanner container.** Measured on
this product's image under Docker Desktop with Docker's default seccomp profile:
`unshare -U` fails with `Operation not permitted`, with and without `cap_drop: ALL`.
Docker's default profile allows namespace creation only with `CAP_SYS_ADMIN`; hosts
that disable unprivileged user namespaces refuse it as well. Making it work means a
custom seccomp profile, `CAP_SYS_ADMIN`, or a setuid sandbox binary: each one is a
weaker scanner container or a host change the operator must make. **Rejected.**

**c. A separate container for repository code.** A second container has its own
process table, its own filesystem and its own network namespace by construction, on
Linux and on Docker Desktop alike, with no extra privilege and no host setting. It can
be started with no secret in its environment, no secret volume, and on a network that
has no route to anything. **Chosen**; details in section 4.

**d. Making the scanner's secrets unreadable to same-user children.**
- A non-dumpable scanner process (`prctl(PR_SET_DUMPABLE, 0)`) makes its `/proc/<pid>/environ`
  and `mem` root-only: closes the `/proc` half of consequence 1 and 3. It does not
  close the token and key files (same uid can open them), the signing key, `/host-code`,
  or anything on the network. Node has no `prctl` without a native addon.
- `hidepid` on `/proc` needs a remount inside the container (`CAP_SYS_ADMIN`) and hides
  other users' processes only; the child is the same user.
- Moving the AI calls and the database access to the backend, so the scanner holds no
  secret at all, closes 1 and most of 2, but repository code would still share a network
  namespace with whatever the scanner must reach, and it is a rewrite of the worker.
Each measure closes a part; none closes the network. **Rejected as the fix**; the third
is the right long-term direction and is listed as follow-up.

## 4. The design

One mechanism: **a step that runs repository code never starts in the scanner. It starts
in `repo-runner`, a container that has nothing worth taking and no way out.**

```
codehardener network        repo_code network (internal: no route out)      repo_egress network
 postgres redis backend ──── scanner ──────────── repo-runner ── repo-egress ─────── package indexes
 n8n dashboard                 (client)   :7020     (agent)   :3128 (allow-list proxy)
                               (llm-runner is on llm_runner, shared only with scanner)
```

**repo-runner** (`backend/src/repo-runner/repo-runner-agent.ts`, started by `agent-main.ts`; the scanner image, started with a
different command; Compose profile `repo-code`):
- no secret in its environment, no secret volume, no `/configs`, no `/host-code`, no
  scan volume, no Docker socket;
- on the `repo_code` network only, which is `internal: true`: Docker gives it no route
  to the internet, to the host, or to another Compose network. Its other members are
  `scanner` (which listens on no port) and `repo-egress`;
- `read_only` root filesystem, `cap_drop: ALL`, `no-new-privileges`, limits on CPU,
  memory and pids; the writable places are two size-limited tmpfs mounts,
  `/scan-target` and `/tmp`, and the two that every container has, `/dev/shm` (64 MB)
  and `/dev/mqueue`. All four are emptied when a session ends;
- the agent runs as root with six capabilities (`SETUID`, `SETGID`, `KILL`, `CHOWN`,
  `DAC_OVERRIDE`, `FOWNER`) for one purpose: every command it is asked to run starts as
  an **unprivileged uid chosen for that scan** (20000 to 20999), never as root and never
  as the agent's own user. Repository code therefore cannot read the agent's memory or
  its channel key, cannot signal it, and cannot outlive the scan. At the end of a scan
  the agent kills every process of that uid twice over: `kill -9 -1` run as that uid,
  then, as root, every process the process table still lists for that uid, repeated
  until none is left. The second pass starts no new process, so a step that filled the
  container's process limit cannot stop it. The agent then empties the four writable
  places and checks that no System V shared memory, semaphore or message queue of that
  uid remains. **If anything of that uid is still there after that, the agent exits**:
  the container stops, which ends every process and discards every tmpfs and IPC object
  in it, and Compose starts a clean one. `no-new-privileges` means no setuid binary in
  the image can give that uid anything back;
- a connection to the agent's port from inside the runner itself is closed at once:
  repository code cannot hold the agent's connections open to keep the scanner out.

**The channel** (`backend/src/repo-runner/wire.ts`, `client.ts`): TCP on the internal
network, port 7020. Both sides prove knowledge of a 256-bit key with an HMAC
challenge-response before any request is read. The agent generates the key on first
start into the `repo_runner_auth` volume (0400, owned by the scanner's uid; the scan
uids cannot read it); `scanner` mounts that volume read-only. The channel carries four
requests: health, open a scan's session, run one argument vector in it, close it. It is
not encrypted: only `scanner`, `repo-runner` and `repo-egress` are on that network, and
what crosses it is the scanned repository and its own output.

**How a step gets there.** Every process the product starts goes through one function
set, `spawn/chokepoint.ts`. For an adapter declared `gated` in `repo-code-classes.ts`,
with the opt-in set, the chokepoint now replaces the start of any program that is not
one of the read-only reviewed tools (`find`, `cat`, `head`, ...) by a start of the
product's own client, which runs the same argument vector in the runner and relays its
output and exit status. There is no other code path: outside the test runner the
chokepoint has no "run it here" branch for these programs, and refuses when no runner
is configured. Adapters are unchanged.

**What the runner receives.** A copy of the scan target, sent by the client when the
scan's first repository-code step starts (regular files, directories and symbolic
links as links; a link's target is never read, so a link to `/proc/self/environ` or to
a token file copies nothing). The scanner's own `/scan-target` is never mounted in the
runner, and the only thing written into it from the runner is a report file at a path
its adapter declared (`targetOutputs`, below): what the other scanners read stays as
cloned. Plus, per step, the step's private scratch paths: its per-run home, and the
report directories and files **its adapter registered when it created them**
(`repo-code-scratch.ts`). Which paths cross is never worked out from the step's text: a
step's arguments can contain a repository file name or the output of an earlier step in
the runner, and both are the repository author's to choose. A step whose text names any
other path under the scratch directory is refused as a tool error.

**What comes back is untrusted.** Standard output and error (bounded by the adapter's
existing `maxBuffer`), an exit status, and the files of the step's own report directory
plus the few report paths an adapter reads inside the target (declared per adapter as
`targetOutputs`, deleted in the runner before the step so a committed report cannot
answer for a tool that did not run). The client accepts regular files only, only under
the paths its adapter registered or declared, with limits on count, per-file size and total size, and
writes them 0600. A report is parsed by the same adapter code as before, and a result
is stored under that adapter's own scanner name: repository code cannot name a path
outside its report directory and cannot produce findings for another scanner.

**Egress.** Dependency installs need package indexes, so "no network" is not an option
for the steps that install. `repo-egress` (`backend/src/repo-runner/egress-proxy.ts`,
uid 1001, read-only, no capabilities) is the only way out: an HTTP proxy that forwards
only to an allow-list of package-index host names on port 443 (npm, PyPI, Maven
Central, Gradle plugins, RubyGems, Packagist, Go, crates.io) plus the entries the
operator adds in `REPO_CODE_EGRESS_ALLOW`, and refuses any name that resolves to a
private, loopback, link-local or metadata address unless the operator listed that exact
`host:port`. A tunnel to a built-in index must also be TLS for that index: the proxy reads
the server name in the client's first bytes (`tls-sni.ts`) and forwards nothing unless it
is the host that was allowed. The indexes sit behind shared content networks, where the
server name, not the address, chooses the site; without this check a tunnel "to the npm
registry" could ask that network for any other site it serves. Compose alone cannot filter by destination; this proxy is how it is
bounded. Repository-code scanners that test a running application (artillery, locust,
newman, playwright, backstop, pa11y-ci, restler) reach it only if the operator lists
its `host:port` there and the tool honours the proxy variables.

**Concurrency.** The scanner runs one scan at a time and the runner holds one session
at a time. A second scan that asks while a step of the first is still running is told
`busy` and its repository-code scanners skip. A new scan otherwise replaces the previous
session: all its processes are killed, both tmpfs mounts are emptied and a different
uid is used, so nothing is shared between two scans.

**Limits.** CPU, memory and pids by Compose (`REPO_CODE_CPUS`, `REPO_CODE_MEMORY`,
`REPO_CODE_PIDS_LIMIT`); disk by the tmpfs sizes (`REPO_CODE_WORKSPACE_SIZE`,
`REPO_CODE_TMP_SIZE`; tmpfs is memory, so it counts against the memory limit); time by
the adapter's own timeout (the client is killed, the connection closes, the agent kills
the step's process group) and by the agent's own cap per step and idle limit per
session.

**Fail closed.** With the opt-in set, a scan first asks the runner for a session. If
the runner is not configured, not running, unhealthy, busy, or the target does not fit
its workspace, every repository-code scanner reports `skipped`, skip reason
`repo_code_isolation_unavailable` (a coverage gap, never a clean result), with a hint
that names the cause and the command to start the runner. It never runs in the scanner
instead. If the runner fails in the middle of a step, the step fails as a tool error.

## 5. What it does not protect against

- **The scanned repository itself.** Repository code can read and change its own copy of
  the target and send it to a host on the allow-list. Nothing of the operator's is in
  that copy.
- **The package indexes.** A step can download and run any package from an allowed index,
  and can encode data in the requests it makes there.
- **Hosts the operator adds** to `REPO_CODE_EGRESS_ALLOW`, including a target
  application: repository code can send it any request.
- **DNS.** On Docker Engine releases whose embedded resolver still forwards external
  names for internal networks, a lookup is a narrow way to send data out.
- **Kernel and Docker escapes.** A container is not a virtual machine. On Docker Desktop
  the Linux VM is a second layer; on Linux there is none.
- **Denial of service inside the runner.** A step can use the runner's whole CPU, memory,
  pids and tmpfs; the scan's other repository-code steps then fail. The scanner and the
  rest of the stack have their own limits.
- **Wrong results from repository code.** A hostile test suite can report that it passed.
  That was always true; the result is confined to that scanner's own entry.
- **Tools that do not use the proxy variables.** A step gets `HTTP_PROXY`/`HTTPS_PROXY`
  (both spellings). npm and pip use them. Maven and Gradle read their proxy from JVM
  properties or their own settings instead; nothing sets those in 0.2.2, so a pitest build
  that has to download dependencies fails to connect in the runner. That is a loss of
  function, not of isolation, and it is not fixed in this release.
- **A very large step.** A step travels to the client as one argument, which Linux
  limits to 128 KiB. A step with a longer argument vector or environment fails as a tool
  error; it does not run anywhere else.
- **Scanners that are not in the repository-code list.** They still run in the scanner.
  A tool tricked into executing repository content would have the scanner's reach; that
  is what the per-tool review in `repo-code-classes.ts` is for.
- **The scanner's own secrets, from the scanner.** They are still in the worker's
  environment. Follow-up below.

## 6. Where it is not available

`docker-compose.prod.yml` and the Helm chart do not define the runner in 0.2.2. There
the opt-in changes nothing useful: repository-code scanners skip with
`repo_code_isolation_unavailable`. The same holds for the per-scan container mode and
for the backend's self-test endpoint (`tests.controller.ts`), which is refused.

## 7. How it is verified

- Unit tests: `backend/src/repo-runner/*.test.ts` (wire limits, path confinement, links
  never followed, the handshake, the proxy's allow-list and server-name check, the
  runner's Compose settings pinned value by value in `compose-isolation.test.ts`) and
  `backend/src/services/scanners/repo-code-isolation.test.ts`,
  `spawn/chokepoint.repo-code.test.ts` (routing, no local branch, fail-closed skip).
  Each security test was checked against a source mutation that removes its guard.
- A live check in a throwaway stack with sentinel secrets, before and after (2026-11-15):
  the table is in the 0.2.2 changelog entry. It is a measurement of the attempts listed
  there, on Docker Desktop for macOS, not a proof that no other path exists.

## 8. Follow-up (not in 0.2.2)

1. Take the secrets out of the worker: AI calls and database writes made by a service
   that never handles a scan target, so that a scanner tool tricked into running code
   finds nothing either.
2. `cap_drop: ALL`, `no-new-privileges` and a read-only root for `scanner` itself.
3. The runner for `docker-compose.prod.yml` and Helm (a pod with a NetworkPolicy).
4. A password on Redis; stop publishing its port by default.
5. Per-session egress rules so a scan's target URL is allowed for that scan only.
