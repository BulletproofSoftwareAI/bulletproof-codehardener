/**
 * REQ-SB-001 — the scanner IMAGE is keyless and has no `claude` CLI.
 *
 * ── 0.2.2: WHAT CHANGED UNDER THIS FILE ────────────────────────────────────────────
 * The row below was written when the only transport was a bridge on the HOST and the
 * compose file pinned the API key empty. Since 0.2.2 (docs/AI-TRANSPORTS.md):
 *   - the bridge runs in the optional `llm-runner` CONTAINER, not on the host. The
 *     scanner image still contains no CLI, which is what this file checks; the CLI
 *     lives only in the llm-runner image;
 *   - the API key is passed through to the scanner when the OPERATOR sets it (route
 *     A). So "no key in a running scanner container" is no longer a property of the
 *     product, and the arm that asserted it on the live container is gone (it also
 *     printed the value it found into the failure message). The IMAGE-level arm stays:
 *     a container started from the image with nothing passed has no key.
 * The BRD row is quoted as written; its "host-side process" wording is superseded.
 *
 * The row (docs/BRD-scanner-blindness.md:320):
 *
 *   "The LLM analyzer transport MUST execute `claude -p` as a host-side process running
 *    as the invoking host user. No `claude` invocation may originate inside any
 *    container."
 *
 *   Acceptance: "Integration test: with `ANTHROPIC_API_KEY` unset in every container, a
 *   `deep` scan completes with `llm-vuln-scan` in an executed state and >=1 finding
 *   against the §6 fixture. `docker exec <scanner container> which claude` returns
 *   non-zero."
 *
 * ── WHAT THIS FILE PROVES, AND WHAT IT DOES NOT ────────────────────────────────────
 * The acceptance is two independent claims and this file closes ONE of them.
 *
 *   CLOSED HERE — the keyless + no-CLI claim. `ANTHROPIC_API_KEY` is unset inside the
 *   container and `which claude` returns non-zero, run against the real image and, when
 *   the operator's stack is up, against the real running container the sentence names.
 *
 *   RESIDUAL — NOT CLOSED HERE — the ">=1 finding from a deep scan" claim. It needs, all
 *   at once: the compose stack (postgres + redis + backend + scanner) up; a host-run
 *   `scripts/claude-bridge.mjs` authenticated against the OPERATOR'S OWN Claude
 *   subscription, which spends real quota on every run; a project row with
 *   `llm_analysis_enabled = true` (the stages are inert without it); and the pinned §6.1
 *   fixture at `src-checkouts/bulletproofsoftware-ai--bulletproof-agent-economics`,
 *   git HEAD `2d8b192150086cd219b9085faa7ce625e9a2f27e`, asserted before the run per
 *   NFR-SB-D004. That is the "live proof scan" of BRD §6.1 and it is host-initiated by
 *   construction — a testcontainers harness cannot stand it up, and a harness that
 *   spends subscription quota on every CI run should not exist.
 *
 *   The residual half is deliberately left as a gap rather than simulated. A stubbed
 *   transport returning a canned finding would make this file green while proving
 *   nothing about REQ-SB-001, whose entire subject is WHICH PROCESS makes the call.
 *
 * ── SKIPPING ───────────────────────────────────────────────────────────────────────
 * Mirrors `global-setup.ts`: if Docker or the scanner image is unavailable the suite
 * skips LOUDLY — a banner naming the reason, and the describe reported as skipped. Set
 * INTEGRATION_SCANNER_REQUIRED=1 to make an unavailable Docker/image a hard failure
 * instead (the same contract INTEGRATION_DB_REQUIRED=1 has for PostgreSQL).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';

/** Overridable so a CI job that tags its build differently can still run this. */
const SCANNER_IMAGE = process.env.SCANNER_IMAGE ?? 'codehardener-scanner:latest';
const REQUIRED = process.env.INTEGRATION_SCANNER_REQUIRED === '1';

interface Ran {
  code: number | null;
  stdout: string;
  stderr: string;
}

function docker(args: string[], timeoutMs = 60_000): Ran {
  const r = spawnSync('docker', args, { encoding: 'utf8', timeout: timeoutMs });
  return {
    code: r.status,
    stdout: (r.stdout ?? '').trim(),
    stderr: (r.stderr ?? '').trim() || (r.error ? r.error.message : ''),
  };
}

function banner(lines: string[]): void {
  const bar = '='.repeat(78);
  process.stderr.write(`\n${bar}\n${lines.join('\n')}\n${bar}\n\n`);
}

// ── availability probe, at module load so the hard-fail flag can throw ──────────────

function probe(): string | null {
  const daemon = docker(['version', '--format', '{{.Server.Version}}'], 20_000);
  if (daemon.code !== 0) {
    return `no Docker daemon: ${daemon.stderr || 'docker version failed'}`;
  }
  const image = docker(['image', 'inspect', SCANNER_IMAGE, '--format', '{{.Id}}'], 20_000);
  if (image.code !== 0) {
    return `scanner image ${SCANNER_IMAGE} is not built locally (build it with \`docker compose build scanner\`)`;
  }
  return null;
}

const skipReason = probe();

if (skipReason) {
  if (REQUIRED) {
    throw new Error(
      `INTEGRATION_SCANNER_REQUIRED=1 but the keyless-container suite cannot run: ${skipReason}`,
    );
  }
  banner([
    'SKIPPED: the REQ-SB-001 keyless-container tests did NOT run.',
    '',
    `Reason: ${skipReason}`,
    '',
    'These are the only coverage of the acceptance clause "docker exec <scanner',
    'container> which claude returns non-zero". The static half of the same clause',
    '(backend/src/services/scanners/req-sb-001-container-has-no-claude-cli.test.ts)',
    'runs without Docker and asserts the image RECIPE installs no CLI — but nothing',
    'else checks the BUILT IMAGE, and a green unit run does NOT mean the shipped',
    'container is keyless.',
    '',
    'To run them: start Docker and `docker compose build scanner`, then',
    '`npm run test:db` from backend/.',
    'To make an unavailable image a hard failure: INTEGRATION_SCANNER_REQUIRED=1.',
  ]);
}

/**
 * A container from the scanner image, started with NO `ANTHROPIC_API_KEY`.
 *
 * `sleep` overrides the image CMD (`node dist/worker.js`), so the worker never starts
 * and the container needs neither postgres nor redis. What is under test is the IMAGE
 * CONTENTS and the process environment, neither of which the worker affects.
 */
let throwaway = '';

/** A container of the operator's actually-running stack, if one is up. */
let liveContainer = '';

beforeAll(() => {
  if (skipReason) return;

  const name = `req-sb-001-keyless-${randomBytes(4).toString('hex')}`;
  // No `-e ANTHROPIC_API_KEY` and no `--env-file`: the variable is absent, which is
  // the precondition the acceptance sentence states ("with ANTHROPIC_API_KEY unset in
  // every container"). Asserted below rather than assumed.
  const run = docker(['run', '-d', '--name', name, SCANNER_IMAGE, 'sleep', '300'], 120_000);
  if (run.code !== 0) {
    throw new Error(`could not start a throwaway ${SCANNER_IMAGE} container: ${run.stderr}`);
  }
  throwaway = name;

  // The acceptance names "<scanner container>" — the real one. Use it when it exists,
  // as an ADDITIONAL arm; its absence must never fail the suite, because whether the
  // operator's stack happens to be up is not a property of the product.
  const ps = docker(['ps', '--filter', `ancestor=${SCANNER_IMAGE.split(':')[0]}`, '--format', '{{.Names}}']);
  if (ps.code === 0 && ps.stdout) {
    liveContainer = ps.stdout.split('\n').map((s) => s.trim()).filter((s) => s && s !== throwaway)[0] ?? '';
  }
}, 180_000);

afterAll(() => {
  if (throwaway) docker(['rm', '-f', throwaway], 60_000);
});

/** `docker exec` in the given container, through `sh -c` so shell builtins resolve. */
function execIn(container: string, script: string): Ran {
  return docker(['exec', container, 'sh', '-c', script], 30_000);
}

/**
 * The shared assertion set. Applied to the throwaway container (deterministic, needs
 * only the image) and to the live one (what the acceptance sentence literally names).
 */
function assertKeylessAndNoCli(container: string, label: string): void {
  // NON-VACUITY FIRST. Every claim below is "a command returned non-zero", and a
  // `docker exec` that is silently broken — wrong container, exec disabled, no shell —
  // returns non-zero for EVERYTHING. Then the whole suite passes while testing nothing.
  const control = execIn(container, 'which node');
  expect(
    control.code,
    `${label}: \`which node\` failed, so \`docker exec\` itself is not working here — ` +
    `every non-zero assertion below would be vacuous. stderr: ${control.stderr}`,
  ).toBe(0);
  expect(control.stdout, `${label}: \`which node\` returned no path`).toMatch(/node/);

  // THE ACCEPTANCE COMMAND, verbatim: `which claude` returns non-zero.
  const which = execIn(container, 'which claude');
  expect(
    which.code,
    `${label}: \`which claude\` SUCCEEDED (${which.stdout}) — a CLI in the image is the ` +
    `standing precondition for a container-originated \`claude\` call, which REQ-SB-001 forbids`,
  ).not.toBe(0);

  // `which` searches PATH only. These close the two ways a CLI can be present and
  // invokable without ever appearing on PATH.
  const commandV = execIn(container, 'command -v claude');
  expect(commandV.code, `${label}: \`command -v claude\` resolved to ${commandV.stdout}`).not.toBe(0);

  const localBin = execIn(container, 'ls /app/node_modules/.bin/claude');
  expect(
    localBin.code,
    `${label}: the CLI is installed as a project dependency (/app/node_modules/.bin/claude), ` +
    `which \`npx claude\` resolves even though \`which\` does not see it`,
  ).not.toBe(0);
}

describe.skipIf(skipReason !== null)(
  `REQ-SB-001 keyless scanner container${skipReason ? ` — SKIPPED: ${skipReason}` : ''}`,
  () => {
    it('a container from the shipped image has ANTHROPIC_API_KEY unset', () => {
      // The other half of the acceptance precondition. `printenv VAR` exits non-zero
      // when the variable is absent, and prints an empty line when it is set-but-empty
      // — so this distinguishes "absent" from the compose shadow pin's "".
      const printenv = execIn(throwaway, 'printenv ANTHROPIC_API_KEY');
      expect(
        printenv.code,
        `ANTHROPIC_API_KEY is present in the container ("${printenv.stdout}") — the ` +
        `metered transport is reachable from inside`,
      ).not.toBe(0);
      expect(printenv.stdout).toBe('');
    });

    it('`docker exec <scanner container> which claude` returns non-zero (throwaway from image)', () => {
      assertKeylessAndNoCli(throwaway, `throwaway ${SCANNER_IMAGE}`);
    });

    it('the same holds for the operator\'s RUNNING scanner container, when one is up', (ctx) => {
      if (!liveContainer) {
        // Not a failure. Whether the stack is up is not a property of the product, and
        // the arm above already proves the image. Skipped LOUDLY so the reduced
        // coverage is visible in the run output rather than silently assumed.
        banner([
          'PARTIAL: the live-container arm of REQ-SB-001 did not run.',
          '',
          `Reason: no running container was found from image ${SCANNER_IMAGE}.`,
          '',
          'The throwaway-from-image arm still ran and still proves the image is keyless.',
          'What is NOT covered without a live container: a running container whose env',
          'or PATH was altered at deploy time rather than at build time.',
          '',
          'To cover it: `docker compose up -d scanner`, then re-run.',
        ]);
        ctx.skip();
        return;
      }
      assertKeylessAndNoCli(liveContainer, `live container ${liveContainer}`);

      // 0.2.2: NO assertion about the API key in the RUNNING container. Through 0.2.1
      // compose pinned it to "" and this arm asserted the value was empty (and put the
      // value into the failure message). The key is now the operator's to supply
      // (route A, `${ANTHROPIC_API_KEY:-}`), so a non-empty value here is a legitimate
      // configuration, and a test has no business reading it. What a default install
      // passes is asserted statically by llm-runner-compose.test.ts and
      // req-sb-003-credential-surfaces.test.ts.
    });

    it('RESIDUAL, recorded: the ">=1 finding from a deep scan" half of REQ-SB-001 is NOT proven here', () => {
      // An executable note, deliberately. The BRD row has two clauses; this file closes
      // one. Recording the other as a passing "we did not test this" would be a lie, and
      // leaving it unmentioned is how a half-closed row gets marked done.
      //
      // What the missing half needs — none of it available to a testcontainers harness:
      //   1. compose stack up: postgres + redis + backend + scanner
      //   2. an AI transport the operator chose and signed in (0.2.2: the llm-runner
      //      container or an API key; when this was written, a bridge on the host) —
      //      real quota on every run
      //   3. a project with llm_analysis_enabled = true
      //   4. the pinned §6.1 fixture at git HEAD 2d8b192150086cd219b9085faa7ce625e9a2f27e
      //   5. a `deep`-profile scan, with llm-vuln-scan asserted in an *executed* state
      //
      // Tracked as: REQ-SB-001 half-open. Closing it is the BRD §6.1 live proof scan,
      // which is host-initiated by construction and recorded manually (NFR-SB-D002
      // requires >=2 independent runs).
      expect(
        skipReason,
        'this note is only meaningful when the suite actually ran',
      ).toBeNull();
    });
  },
);
