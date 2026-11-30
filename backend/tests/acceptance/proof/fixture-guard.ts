/**
 * NFR-SB-D004 fixture guard.
 *
 * BRD §6.1 pins the proof-scan target to a specific revision and §6.2 records
 * why:
 *
 *   "FIXTURE CAVEATS: (a) pin `src-checkouts` HEAD `2d8b192` — the tree is a live
 *    git checkout and will drift"
 *
 * The existing `nfr-sb-d004-fixture.test.ts` guards a *tarball digest*; nothing
 * guarded the LIVE CHECKOUT this proof actually scans. That is the gap this file
 * closes. It runs BEFORE any scan is started, and it fails LOUDLY — a drifted
 * fixture invalidates every §6.2 assertion, because the line numbers the
 * assertions name (`config.ts:64`, `.env.example:27`, `Dockerfile:[36,44]`,
 * `server.ts:84`, `dashboard/Dockerfile:52`) are properties of THAT revision.
 *
 * Everything here is read-only: `rev-parse`, `status --porcelain`, `cat-file`.
 * Nothing checks anything out, and nothing is written to the fixture.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

/**
 * The fixture's location relative to `~/Code` (the `LOCAL_CODE_DIR` default).
 * BRD §6.1 recorded it as `~/Code/codex-sec/src-checkouts/...`; the checkout has
 * since moved under `~/Code/vendor/` (F-15). Shared by the host and container
 * paths below so the two cannot drift apart again.
 */
const FIXTURE_RELATIVE_PATH =
  'vendor/codex-sec/src-checkouts/bulletproofsoftware-ai--bulletproof-agent-economics';

/**
 * BRD §6.1, "Target" — the host path, derived from the home directory rather
 * than hard-coded. The default, not a requirement.
 */
export const DEFAULT_FIXTURE_PATH = join(homedir(), 'Code', FIXTURE_RELATIVE_PATH);

/**
 * Where the pinned checkout lives on THIS machine. `ACCEPTANCE_FIXTURE_PATH`
 * overrides the BRD-recorded default (e.g. after a `~/Code` reorg moves it).
 * It must be absolute; `sharded-path.test.ts` P0 asserts that. Overriding the
 * path changes WHERE the guard looks, never WHAT it demands: every F1-F5 check
 * below still runs against whatever is found there.
 */
export const FIXTURE_PATH = process.env.ACCEPTANCE_FIXTURE_PATH?.trim() || DEFAULT_FIXTURE_PATH;

/**
 * CI only. A GitHub runner can never hold this checkout — it is a local tree,
 * not a published artifact — so the fixture-replay tests cannot run there.
 * `ACCEPTANCE_FIXTURE_OPTIONAL=1` lets them SKIP, loudly, when (and only when)
 * nothing at all exists at `FIXTURE_PATH`.
 *
 * It does NOT relax the guard. A path that exists but is not a git checkout, or
 * is at the wrong SHA, dirty, or missing an anchor file, still FAILS with the
 * flag set — drift is never skippable. Without the flag an absent fixture fails
 * exactly as before (F1), which is the local default.
 */
export function fixtureSkipReason(fixturePath: string = FIXTURE_PATH): string | null {
  if (process.env.ACCEPTANCE_FIXTURE_OPTIONAL !== '1') return null;
  if (existsSync(fixturePath)) return null;
  return (
    `the BRD §6.1 fixture checkout does not exist at ${fixturePath} and ` +
    'ACCEPTANCE_FIXTURE_OPTIONAL=1 is set (CI: the checkout is local-only)'
  );
}

/**
 * The recorded A/B arms (`reports/llm-scan-ab/{fixed,shipped}.json`, BRD §6.1)
 * are findings about another repository and are not part of every copy of this
 * one. The same rule as the checkout: with `ACCEPTANCE_FIXTURE_OPTIONAL=1` the
 * tests that read them SKIP, loudly, when (and only when) the whole directory
 * is absent. A directory that exists with a file missing or malformed still
 * fails, and without the flag an absent directory fails as before.
 */
export function recordedArmsSkipReason(repoRoot: string): string | null {
  if (process.env.ACCEPTANCE_FIXTURE_OPTIONAL !== '1') return null;
  const dir = join(repoRoot, 'reports', 'llm-scan-ab');
  if (existsSync(dir)) return null;
  return (
    `the BRD §6.1 recorded arms do not exist at ${dir} and ` +
    'ACCEPTANCE_FIXTURE_OPTIONAL=1 is set (they are not in this copy of the repository)'
  );
}

/** Print a skip banner, so a skip is never silent. */
export function warnFixtureSkipped(reason: string, skipped: string): void {
  // stderr directly, not console.warn: vitest drops console output from a file
  // whose tests all pass or skip, which would make this banner invisible.
  process.stderr.write(
    '\n' + '='.repeat(78) +
      `\nNFR-SB-D004 FIXTURE-REPLAY TESTS SKIPPED: ${skipped}\n` +
      `Reason: ${reason}.\n` +
      'These assertions are UNVERIFIED in this run. Run `npm run test:acceptance`\n' +
      'on a host holding the pinned checkout (ACCEPTANCE_FIXTURE_PATH) to verify them.\n' +
      '='.repeat(78) + '\n'
  );
}

/** BRD §6.1, "Pinned revision". */
export const FIXTURE_PINNED_SHA = '2d8b192150086cd219b9085faa7ce625e9a2f27e';

/**
 * The path the same tree is visible at INSIDE the scanner container, via the
 * `${LOCAL_CODE_DIR:-~/Code}:/host-code:ro` mount (docker-compose.yml:202).
 */
export const FIXTURE_CONTAINER_PATH = `/host-code/${FIXTURE_RELATIVE_PATH}`;

/**
 * The repository URL to hand the product. `file://` is the established form for
 * a host-mounted checkout (see `scan-target.test.ts`, which uses
 * `file:///host-code/codehardener`), and it satisfies the
 * `repositoryUrl: z.string().url()` constraint on `POST /api/v1/projects`,
 * which a bare filesystem path does not.
 */
export const FIXTURE_REPO_URL = `file://${FIXTURE_CONTAINER_PATH}`;

/**
 * Files whose exact line numbers the §6.2 assertions depend on. Their presence
 * is asserted at the pinned revision so a fixture that is at the right SHA but
 * missing a file still fails here rather than deep inside an assertion.
 */
export const ANCHOR_FILES = [
  'src/api/middleware/auth.ts',
  'src/config.ts',
  '.env.example',
  'Dockerfile',
  'src/api/server.ts',
  'src/dashboard/Dockerfile',
  'src/api/websocket.ts',
] as const;

export interface FixtureGuardResult {
  ok: boolean;
  /** Every check, in order, with its own pass/fail and what it saw. */
  checks: { id: string; ok: boolean; message: string; observed?: unknown }[];
  observedSha: string | null;
  dirtyPaths: string[];
}

function git(args: string[], cwd: string): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30_000,
  }).trim();
}

/**
 * Run the fixture guard. Pure-ish: reads the filesystem and shells out to `git`
 * with argv (never a shell string), mutates nothing.
 */
export function checkFixture(fixturePath: string = FIXTURE_PATH): FixtureGuardResult {
  const checks: FixtureGuardResult['checks'] = [];
  let observedSha: string | null = null;
  let dirtyPaths: string[] = [];

  // F1 — the fixture directory exists and is a git checkout.
  if (!existsSync(fixturePath) || !statSync(fixturePath).isDirectory()) {
    checks.push({
      id: 'F1',
      ok: false,
      message:
        `FIXTURE GUARD F1 FAIL: the BRD §6.1 target does not exist as a directory: ${fixturePath}. ` +
        `The proof scan cannot run and no §6.2 assertion is meaningful without it.`,
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  if (!existsSync(join(fixturePath, '.git'))) {
    checks.push({
      id: 'F1',
      ok: false,
      message:
        `FIXTURE GUARD F1 FAIL: ${fixturePath} exists but is not a git checkout (no .git). ` +
        `NFR-SB-D004 pins a REVISION, which an unversioned directory cannot have.`,
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  checks.push({ id: 'F1', ok: true, message: `FIXTURE GUARD F1 PASS: ${fixturePath} is a git checkout.` });

  // F2 — HEAD is exactly the pinned revision.
  try {
    observedSha = git(['rev-parse', 'HEAD'], fixturePath);
  } catch (err) {
    checks.push({
      id: 'F2',
      ok: false,
      message: `FIXTURE GUARD F2 FAIL: \`git rev-parse HEAD\` failed in ${fixturePath}: ${String(err)}`,
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  if (observedSha !== FIXTURE_PINNED_SHA) {
    checks.push({
      id: 'F2',
      ok: false,
      message:
        `FIXTURE GUARD F2 FAIL (NFR-SB-D004 — FIXTURE DRIFT): HEAD is ${observedSha}, ` +
        `BRD §6.1 pins ${FIXTURE_PINNED_SHA}. Every §6.2 line-number assertion ` +
        `(config.ts:64, .env.example:27, Dockerfile:[36,44], server.ts:84, ` +
        `dashboard/Dockerfile:52) is a property of the pinned revision and is ` +
        `MEANINGLESS at any other. Restore with: ` +
        `git -C ${fixturePath} checkout ${FIXTURE_PINNED_SHA}`,
      observed: { observedSha, expectedSha: FIXTURE_PINNED_SHA },
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  checks.push({
    id: 'F2',
    ok: true,
    message: `FIXTURE GUARD F2 PASS: HEAD is the pinned ${FIXTURE_PINNED_SHA}.`,
    observed: { observedSha },
  });

  // F3 — the working tree is clean. A dirty tree is drift that `rev-parse` cannot see.
  try {
    const porcelain = git(['status', '--porcelain'], fixturePath);
    dirtyPaths = porcelain.length === 0 ? [] : porcelain.split('\n').map((l) => l.trim());
  } catch (err) {
    checks.push({ id: 'F3', ok: false, message: `FIXTURE GUARD F3 FAIL: \`git status\` failed: ${String(err)}` });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  if (dirtyPaths.length > 0) {
    checks.push({
      id: 'F3',
      ok: false,
      message:
        `FIXTURE GUARD F3 FAIL (NFR-SB-D004 — UNCOMMITTED DRIFT): the fixture is at the pinned SHA but ` +
        `its working tree has ${dirtyPaths.length} modification(s), so the bytes scanned are not the ` +
        `bytes the revision names: ${dirtyPaths.join(' | ')}`,
      observed: { dirtyPaths },
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  checks.push({ id: 'F3', ok: true, message: 'FIXTURE GUARD F3 PASS: working tree is clean.' });

  // F4 — every file a §6.2 assertion anchors on exists at the pinned revision.
  const missing: string[] = [];
  for (const rel of ANCHOR_FILES) {
    try {
      git(['cat-file', '-e', `${FIXTURE_PINNED_SHA}:${rel}`], fixturePath);
    } catch {
      missing.push(rel);
    }
  }
  if (missing.length > 0) {
    checks.push({
      id: 'F4',
      ok: false,
      message:
        `FIXTURE GUARD F4 FAIL: ${missing.length} file(s) that §6.2 assertions anchor on do not exist at ` +
        `${FIXTURE_PINNED_SHA}: ${missing.join(', ')}.`,
      observed: { missing },
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  checks.push({
    id: 'F4',
    ok: true,
    message: `FIXTURE GUARD F4 PASS: all ${ANCHOR_FILES.length} §6.2 anchor files exist at the pinned revision.`,
    observed: { anchorFiles: [...ANCHOR_FILES] },
  });

  // F5 — a ref the product can clone resolves to the pinned SHA.
  //
  // The product clones `file://…` and checks out a branch. The fixture normally
  // sits at a DETACHED HEAD, so `git clone` has no branch to land on unless a
  // branch also points at the pinned commit. Asserting this here converts a
  // confusing mid-scan checkout failure into a named precondition.
  let cloneableRef: string | null = null;
  for (const ref of ['main', 'master', 'HEAD']) {
    try {
      if (git(['rev-parse', '--verify', `${ref}^{commit}`], fixturePath) === FIXTURE_PINNED_SHA) {
        cloneableRef = ref;
        break;
      }
    } catch {
      /* ref absent — try the next */
    }
  }
  if (cloneableRef === null) {
    checks.push({
      id: 'F5',
      ok: false,
      message:
        `FIXTURE GUARD F5 FAIL: no branch (main/master) and not HEAD resolves to ${FIXTURE_PINNED_SHA}. ` +
        `The product clones the fixture over file:// and checks out a branch; with the pinned commit ` +
        `unreachable from any branch the checkout will land somewhere else, silently scanning the wrong tree.`,
    });
    return { ok: false, checks, observedSha, dirtyPaths };
  }
  checks.push({
    id: 'F5',
    ok: true,
    message: `FIXTURE GUARD F5 PASS: ref '${cloneableRef}' resolves to the pinned SHA, so a clone can reach it.`,
    observed: { cloneableRef },
  });

  return { ok: checks.every((c) => c.ok), checks, observedSha, dirtyPaths };
}

/**
 * Throw with the full guard transcript unless the fixture is exactly as pinned.
 * The runner calls this BEFORE creating a project or starting a scan, so a
 * drifted fixture costs zero Anthropic quota.
 */
export function assertFixturePinned(fixturePath: string = FIXTURE_PATH): FixtureGuardResult {
  const res = checkFixture(fixturePath);
  if (!res.ok) {
    const failed = res.checks.filter((c) => !c.ok).map((c) => c.message);
    throw new Error(
      'FIXTURE GUARD FAILED (NFR-SB-D004). The BRD §6 proof scan was NOT started.\n' +
        res.checks.map((c) => `  [${c.ok ? 'PASS' : 'FAIL'}] ${c.message}`).join('\n') +
        `\n\nUnmet: ${failed.length} check(s).`
    );
  }
  return res;
}
