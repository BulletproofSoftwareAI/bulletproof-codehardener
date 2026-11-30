#!/usr/bin/env tsx
/**
 * BRD Appendix Z.2 clause 5 — the NEGATIVE CONTROL, executed and RECORDED.
 *
 * Verbatim (docs/BRD-scanner-blindness.md:1218-1220):
 *
 *   "Negative control: the assertion suite MUST FAIL when executed against the
 *    pre-fix commit (`358c7258`). An AC that passes on the unfixed build is void
 *    by construction. CI must record the negative-control result, not merely the
 *    positive one."
 *
 * ── WHAT CAN AND CANNOT BE PROVEN WITHOUT QUOTA ─────────────────────────────
 *
 * "Executed against the pre-fix commit" has a behavioural reading and a static
 * reading, and they cost very different things. Both are run here, and each is
 * labelled with what it does and does not establish.
 *
 *  N1 — STATIC, free. Assert against the SOURCE at `358c7258` that the fixes
 *       whose effects the suite tests are genuinely ABSENT there. This is what
 *       makes `358c7258` a legitimate pre-fix marker rather than an arbitrary
 *       ref: if the pre-fix tree already contained the §3.4.1 directive and the
 *       read log, "the suite fails there" would prove nothing about the suite.
 *       Verified markers, each confirmed present at HEAD and absent at the ref:
 *         · the §3.4.1 CROSS-ARTIFACT CORRELATION directive (WS4)
 *         · `evidence.filesReadLog`            (REQ-SB-051)
 *         · `evidence.coverageSource`          (Appendix Z.1 / REQ-SB-067)
 *
 *  N2 — BEHAVIOURAL PROXY, free. Run the §6.2 assertion suite against
 *       `reports/llm-scan-ab/shipped.json`, which BRD §6.1 names as "Recorded
 *       pre-fix baseline". The suite must FAIL. This is the recorded output of
 *       the pre-fix prompt on the pinned fixture — the closest thing to
 *       pre-fix behaviour that exists without re-running one.
 *
 *  N3 — BEHAVIOURAL, NOT RUN HERE. Building `358c7258` and executing a live
 *       `deep` scan on the pinned fixture. This SPENDS ANTHROPIC QUOTA and is
 *       the operator's call. Its absence is reported explicitly as an open item,
 *       never quietly folded into a pass.
 *
 * The worktree method follows the one recorded in `docs/analysis/inc1-qa-report.md`
 * (a `git worktree add` at this same commit). It NEVER checks anything out in the
 * main working tree — other agents are live in it.
 *
 * Usage, from backend/:  npx tsx tests/acceptance/cli/negative-control.ts
 * Exit: 0 the negative control HOLDS · 1 it does not · 2 setup failure
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { adaptRecordedAb } from '../proof/adapters.js';
import { runMustFindSuite } from '../proof/must-find.js';
import { makeRunId, renderSuite, writeRunArtifact } from '../proof/report.js';
import { PRE_FIX_REF, resolvePreFixRef } from '../proof/timing.js';
import { summarize, type AssertionResult, type AssertionSuiteResult } from '../proof/types.js';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..');

/**
 * Source markers whose ABSENCE at the pre-fix ref and PRESENCE at HEAD is what
 * makes the ref a real "before". Each was verified in both trees before being
 * written here; none is assumed.
 */
const MARKERS: { id: string; file: string; needle: string; requirement: string }[] = [
  {
    id: 'N1.1',
    file: 'backend/src/services/scanners/llm-vuln-scan.ts',
    needle: 'CROSS-ARTIFACT CORRELATION',
    requirement: 'REQ-SB-050 / §3.4.1 normative prompt text (Workstream 4)',
  },
  {
    id: 'N1.2',
    file: 'backend/src/types/index.ts',
    needle: 'filesReadLog',
    requirement: 'REQ-SB-051 — the read log itself',
  },
  {
    id: 'N1.3',
    file: 'backend/src/services/scanners/pipeline.ts',
    needle: 'coverageSource',
    requirement: 'Appendix Z.1 / REQ-SB-067 — coverage provenance',
  },
];

function gitShow(ref: string, path: string): string | null {
  try {
    return execFileSync('git', ['show', `${ref}:${path}`], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function staticNegativeControl(preFixSha: string): AssertionResult[] {
  const out: AssertionResult[] = [];
  for (const m of MARKERS) {
    const pre = gitShow(preFixSha, m.file);
    const head = gitShow('HEAD', m.file);
    const spec =
      `The fix marker '${m.needle}' (${m.requirement}) must be ABSENT at the pre-fix ref and ` +
      `PRESENT at HEAD. Otherwise ${PRE_FIX_REF} is not a pre-fix marker for this work.`;
    const provenance = 'BRD Appendix Z.2 clause 5 (static half)';

    if (pre === null || head === null) {
      out.push({
        id: m.id,
        name: `pre-fix marker: ${m.needle}`,
        spec,
        provenance,
        status: 'NOT_EVALUABLE',
        message:
          `${m.id} NOT_EVALUABLE: ${m.file} could not be read at ` +
          `${pre === null ? preFixSha : 'HEAD'} — the file did not exist at that revision.`,
        observed: { file: m.file, preExists: pre !== null, headExists: head !== null },
      });
      continue;
    }

    const preCount = pre.split(m.needle).length - 1;
    const headCount = head.split(m.needle).length - 1;
    const ok = preCount === 0 && headCount > 0;
    out.push({
      id: m.id,
      name: `pre-fix marker: ${m.needle}`,
      spec,
      provenance,
      status: ok ? 'PASS' : 'FAIL',
      message: ok
        ? `${m.id} PASS: '${m.needle}' appears ${headCount}x at HEAD and 0x at ${preFixSha.slice(0, 8)} ` +
          `in ${m.file}. ${m.requirement} genuinely postdates the ref.`
        : `${m.id} FAIL: '${m.needle}' appears ${preCount}x at ${preFixSha.slice(0, 8)} and ${headCount}x ` +
          `at HEAD in ${m.file}. ${preCount > 0 ? 'The fix is ALREADY PRESENT at the supposed pre-fix ref, so the ref does not mark a "before".' : 'The marker is absent at HEAD too, so it does not mark the fix at all.'}`,
      observed: { file: m.file, needle: m.needle, preFixCount: preCount, headCount },
    });
  }
  return out;
}

/**
 * Materialize the pre-fix ref in a throwaway worktree.
 *
 * Purely so the negative control can be reproduced against a REAL CHECKOUT
 * rather than only against `git show` output — the method recorded in
 * docs/analysis/inc1-qa-report.md. The worktree lives under the OS temp dir,
 * outside the repository, and is removed in a finally block. The main working
 * tree is never checked out, reset, stashed or restored.
 */
function withWorktree<T>(sha: string, fn: (dir: string) => T): T {
  const base = mkdtempSync(join(tmpdir(), 'brd6-negctl-'));
  const dir = join(base, 'prefix');
  execFileSync('git', ['worktree', 'add', '--detach', dir, sha], {
    cwd: REPO_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 180_000,
  });
  try {
    return fn(dir);
  } finally {
    try {
      execFileSync('git', ['worktree', 'remove', '--force', dir], {
        cwd: REPO_ROOT,
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 120_000,
      });
    } catch {
      /* fall through to the rm below */
    }
    rmSync(base, { recursive: true, force: true });
    try {
      execFileSync('git', ['worktree', 'prune'], { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch {
      /* nothing further to do; a pruned-later stale entry is harmless */
    }
  }
}

function main(): void {
  const sha = resolvePreFixRef(REPO_ROOT);
  if (sha === null) {
    process.stderr.write(
      `FATAL: pre-fix ref '${PRE_FIX_REF}' does not resolve to a commit in ${REPO_ROOT}.\n` +
        `Appendix Z.2 clause 5 and the operator's 2026-08-17 NFR-SB-P001 ruling both define ` +
        `"pre-fix" as exactly that ref. STOP — do not substitute another.\n`
    );
    process.exit(2);
  }
  process.stdout.write(`pre-fix ref ${PRE_FIX_REF} -> ${sha}\n\n`);

  // N1 — static, via a real checkout so the result is reproducible by hand.
  const staticResults = withWorktree(sha, (dir) => {
    process.stdout.write(`worktree materialized at ${dir}\n`);
    // Corroborate that the worktree really is the ref, independently of `git show`.
    const headThere = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
    if (headThere !== sha) {
      throw new Error(`worktree HEAD is ${headThere}, expected ${sha}`);
    }
    const corroborated = MARKERS.map((m) => {
      const p = join(dir, m.file);
      const present = existsSync(p) && readFileSync(p, 'utf8').includes(m.needle);
      return `${m.needle} in checkout: ${present ? 'PRESENT' : 'absent'}`;
    });
    process.stdout.write(`  worktree corroboration: ${corroborated.join(' | ')}\n\n`);
    return staticNegativeControl(sha);
  });

  const n1: AssertionSuiteResult = summarize(
    'N1 — STATIC negative control at the pre-fix ref (free)',
    `${PRE_FIX_REF} (${sha})`,
    staticResults
  );

  // N2 — behavioural proxy against the recorded pre-fix baseline.
  const shippedPath = resolve(REPO_ROOT, 'reports', 'llm-scan-ab', 'shipped.json');
  const shipped = adaptRecordedAb(JSON.parse(readFileSync(shippedPath, 'utf8')), 'shipped.json');
  const mustFind = runMustFindSuite(shipped);

  // Z.2 clause 5 requires the suite to FAIL here. So the CONTROL passes exactly
  // when the suite fails — the polarity is inverted, deliberately and visibly.
  const n2Result: AssertionResult = {
    id: 'N2',
    name: 'The §6.2 suite FAILS against the recorded pre-fix baseline',
    spec:
      'Negative control: the assertion suite MUST FAIL when executed against the pre-fix commit ' +
      '(`358c7258`). An AC that passes on the unfixed build is void by construction.',
    provenance: 'BRD Appendix Z.2 clause 5 (behavioural half, recorded-baseline proxy)',
    status: mustFind.verdict === 'FAIL' ? 'PASS' : 'FAIL',
    message:
      mustFind.verdict === 'FAIL'
        ? `N2 PASS (control HOLDS): the §6.2 MUST-FIND suite returns FAIL against shipped.json, the ` +
          `recorded pre-fix baseline. ${mustFind.results.filter((r) => r.status === 'FAIL').length} assertion(s) ` +
          `failed and ${mustFind.results.filter((r) => r.status === 'NOT_EVALUABLE').length} were unevaluable; ` +
          `ZERO passed. The suite is not vacuous.`
        : `N2 FAIL (control BROKEN): the §6.2 MUST-FIND suite returned '${mustFind.verdict}' against the ` +
          `recorded pre-fix baseline. An assertion set that the unfixed build satisfies is void by ` +
          `construction and must be tightened before any positive result from it is believed.`,
    observed: {
      suiteVerdict: mustFind.verdict,
      perAssertion: Object.fromEntries(mustFind.results.map((r) => [r.id, r.status])),
      baselineArtifact: shippedPath,
    },
  };

  // N3 — declared, not run.
  const n3Result: AssertionResult = {
    id: 'N3',
    name: 'Live pre-fix build scanned end-to-end',
    spec:
      'The strongest reading of Z.2 clause 5: build `358c7258` and run a live `deep` scan of the ' +
      'pinned fixture against it, then execute the assertion suite over that result.',
    provenance: 'BRD Appendix Z.2 clause 5 (strongest behavioural reading)',
    status: 'NOT_EVALUABLE',
    message:
      'N3 NOT_EVALUABLE — DECLARED, NOT RUN. Executing the suite against a live build of ' +
      `${PRE_FIX_REF} requires a real deep scan and therefore SPENDS ANTHROPIC QUOTA, which is the ` +
      'operator\'s call and not this harness\'s. N1 and N2 together establish that the ref genuinely ' +
      'predates the fixes and that the suite fails on recorded pre-fix output; neither establishes ' +
      'that a live pre-fix build fails it. That gap is recorded here rather than closed by assumption.',
    observed: { requiresQuota: true, preFixSha: sha },
  };

  const n23: AssertionSuiteResult = summarize(
    'N2/N3 — BEHAVIOURAL negative control',
    'reports/llm-scan-ab/shipped.json',
    [n2Result, n3Result]
  );

  const suites = [n1, n23];
  for (const s of suites) process.stdout.write(renderSuite(s) + '\n\n');

  // Z.2 clause 5: "CI must record the negative-control result, not merely the
  // positive one." Recorded unconditionally, holding or broken.
  const holds = n1.verdict === 'PASS' && n2Result.status === 'PASS';
  const runId = makeRunId('negative-control');
  const { json, txt } = writeRunArtifact(REPO_ROOT, {
    runId,
    kind: 'negative control against the pre-fix ref (BRD Appendix Z.2 clause 5)',
    createdAt: new Date().toISOString(),
    context: {
      preFixRef: PRE_FIX_REF,
      preFixSha: sha,
      controlHolds: holds,
      quotaSpent: 'none — static source comparison plus the recorded pre-fix baseline',
      openItem: holds ? 'N3: a live pre-fix build has not been scanned (requires quota).' : null,
    },
    suites,
    overallVerdict: holds ? 'INCOMPLETE' : 'FAIL',
  });

  process.stdout.write(
    `NEGATIVE CONTROL: ${holds ? 'HOLDS (with N3 open)' : 'BROKEN'}\n` +
      `RECORDED : ${json}\n           ${txt}\n`
  );
  process.exit(holds ? 0 : 1);
}

try {
  main();
} catch (err) {
  process.stderr.write(`\nFATAL: ${err instanceof Error ? err.stack : String(err)}\n`);
  process.exit(2);
}
