/**
 * Non-vacuity tests for the BRD §6 proof harness.
 *
 * The harness is an assertion set. The only interesting property of an assertion
 * set is whether it DISCRIMINATES, and there is exactly one way to establish
 * that without spending Anthropic quota: run it against the two artifacts BRD
 * §6.1 already names as the two arms.
 *
 *   `reports/llm-scan-ab/fixed.json`   — "Recorded target behavior"     -> MUST PASS
 *   `reports/llm-scan-ab/shipped.json` — "Recorded pre-fix baseline"    -> MUST FAIL
 *
 * A suite that fails the known-good is broken. A suite that passes the known-bad
 * is vacuous — and BRD Appendix Z.2 clause 5 says so in as many words: "An AC
 * that passes on the unfixed build is void by construction."
 *
 * These tests are the standing guard on that property. They also pin the exact
 * assertions each arm fails, so a future edit that quietly relaxes one of them
 * shows up here as a changed expectation rather than as a green run.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { adaptRecordedAb, categoryFromRuleId, repoRelative, adaptLiveFindings } from './proof/adapters.js';
import { findAllCitedFiles, findCitations, matchAnchor, pathSuffixes } from './proof/citations.js';
import {
  assertNegativeControl,
  diagnoseRelaxedSubject,
  matcherSensitivity,
  REQUIRED_ANCHORS,
  runMustFindSuite,
} from './proof/must-find.js';
import {
  checkFixture,
  FIXTURE_PINNED_SHA,
  FIXTURE_REPO_URL,
  fixtureSkipReason,
  recordedArmsSkipReason,
  warnFixtureSkipped,
} from './proof/fixture-guard.js';
import {
  assertAc001,
  assertAc002ReadLog,
  assertAc002Z1,
  assertAc002Z2,
  assertAc002Z3,
  assertAc002Z4,
} from './proof/live-gates.js';
import type { ProofFindingSet, ProofScanRecord } from './proof/types.js';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..');

const ARMS_SKIP = recordedArmsSkipReason(REPO_ROOT);
if (ARMS_SKIP) warnFixtureSkipped(ARMS_SKIP, 'must-find.test.ts N1-N3, N5, A2-1 to A2-3, D2, X1, X2');
/** `it` for a test that reads a recorded arm. */
const itArms = it.skipIf(ARMS_SKIP !== null);

function loadArm(name: 'fixed' | 'shipped'): ProofFindingSet {
  const p = resolve(REPO_ROOT, 'reports', 'llm-scan-ab', `${name}.json`);
  return adaptRecordedAb(JSON.parse(readFileSync(p, 'utf8')), `${name}.json`);
}

// ────────────────────────────────────────────────────────────────────────────

describe('BRD §6.2 MUST-FIND — non-vacuity against the two recorded arms', () => {
  itArms('N1: fixed.json (recorded target behavior) PASSES all five assertions', () => {
    const suite = runMustFindSuite(loadArm('fixed'));
    const failures = suite.results.filter((r) => r.status !== 'PASS');
    expect(
      failures.map((f) => `${f.id}: ${f.message}`),
      'the known-GOOD arm must satisfy every assertion; a failure here means the suite is broken, not the product'
    ).toEqual([]);
    expect(suite.verdict).toBe('PASS');
    expect(suite.results).toHaveLength(5);
  });

  itArms('N2: shipped.json (recorded pre-fix baseline) FAILS — the suite is not vacuous', () => {
    const suite = runMustFindSuite(loadArm('shipped'));
    expect(suite.verdict).toBe('FAIL');
    expect(suite.results.some((r) => r.status === 'PASS')).toBe(false);
  });

  itArms('N3: shipped.json fails the SPECIFIC assertions the BRD predicts, for the stated reasons', () => {
    const byId = Object.fromEntries(runMustFindSuite(loadArm('shipped')).results.map((r) => [r.id, r]));

    // §6.1: the pre-fix baseline is "1 finding, HIGH". Assertion 1 wants CRITICAL.
    expect(byId['MUST-FIND-1']!.status).toBe('FAIL');
    expect(byId['MUST-FIND-1']!.message).toContain('severity != CRITICAL');

    // 2 and 3 bind to the assertion-1 finding, which does not exist -> not satisfied.
    expect(byId['MUST-FIND-2']!.status).toBe('NOT_EVALUABLE');
    expect(byId['MUST-FIND-3']!.status).toBe('NOT_EVALUABLE');

    // §6.2 assertion 4 calls F-02 "the finding no shipped-arm run produced".
    expect(byId['MUST-FIND-4']!.status).toBe('FAIL');
    expect(byId['MUST-FIND-4']!.message).toContain('no finding is anchored at src/dashboard/Dockerfile');

    expect(byId['MUST-FIND-5']!.status).toBe('FAIL');
    expect(byId['MUST-FIND-5']!.message).toContain('no finding is anchored at src/api/websocket.ts');
  });

  it('N4: NOT_EVALUABLE never yields PASS — an unrunnable assertion is not a satisfied one', () => {
    const set: ProofFindingSet = { sourceLabel: 'empty', sourceKind: 'recorded-ab-artifact', arm: 'fixed', findings: [] };
    const suite = runMustFindSuite(set);
    expect(suite.verdict).not.toBe('PASS');
    expect(suite.results.filter((r) => r.status === 'NOT_EVALUABLE').length).toBeGreaterThan(0);
  });

  itArms('N5: the §6.2 NEGATIVE CONTROL holds on the shipped arm and not on the fixed arm', () => {
    // "<=1 finding rated <=HIGH" — true of the pre-fix baseline by construction.
    expect(assertNegativeControl(loadArm('shipped')).status).toBe('PASS');
    // The fixed arm produces 10 findings including a CRITICAL, so the control
    // must NOT hold there. If it did, the control would not be controlling.
    const onFixed = assertNegativeControl(loadArm('fixed'));
    expect(onFixed.status).toBe('FAIL');
    expect(onFixed.message).toContain('yielded 10 findings');
    expect(onFixed.message).toContain('rated above HIGH');
  });
});

describe('§6.2 assertion 2 — the load-bearing cross-artifact assertion', () => {
  itArms('A2-1: the shipped single-anchor description fails STRICT on three of four anchors', () => {
    const sens = matcherSensitivity(loadArm('shipped'))!;
    expect(sens).not.toBeNull();
    expect((sens['strict'] as { missing: string[] }).missing).toEqual([
      'src/config.ts:64',
      '.env.example:27',
      'src/api/server.ts:84',
    ]);
  });

  itArms('A2-2: SENSITIVITY — under the TOLERANT matcher the shipped arm satisfies all four anchors', () => {
    // Recorded deliberately. §6.2 assertion 2 is discriminating only under the
    // literal (STRICT) reading of its anchor strings: the shipped description
    // does name all four artifacts, in looser forms ("`.env.example` line 27",
    // "config.ts:64", "server.ts:84"). The graded matcher is STRICT for exactly
    // this reason. See the operator note in the harness report.
    const sens = matcherSensitivity(loadArm('shipped'))!;
    expect((sens['tolerant'] as { missing: string[] }).missing).toEqual([]);
    expect(sens['verdictUses']).toBe('strict');
  });

  itArms('A2-3: the fixed arm satisfies all four anchors under BOTH matchers', () => {
    const sens = matcherSensitivity(loadArm('fixed'))!;
    expect((sens['strict'] as { missing: string[] }).missing).toEqual([]);
    expect((sens['tolerant'] as { missing: string[] }).missing).toEqual([]);
  });

  it('A2-4: a genuine single-file report at auth.ts:31 is REJECTED as the named failure mode', () => {
    // §6.2, verbatim: "A single-file report at `auth.ts:31` is the shipped-prompt
    // failure mode and must NOT pass."
    const set: ProofFindingSet = {
      sourceLabel: 'synthetic single-file report',
      sourceKind: 'recorded-ab-artifact',
      arm: 'fixed',
      findings: [
        {
          id: 'S-01',
          file: 'src/api/middleware/auth.ts',
          line: 31,
          category: 'auth-bypass',
          severity: 'CRITICAL',
          title: 'Auth bypass',
          description:
            'authMiddleware at src/api/middleware/auth.ts:31 grants admin to unauthenticated callers. ' +
            'See also src/api/middleware/auth.ts:41.',
          exploitScenario: 'An attacker curls the port and gets admin.',
          raw: {},
        },
      ],
    };
    const suite = runMustFindSuite(set);
    const a2 = suite.results.find((r) => r.id === 'MUST-FIND-2')!;
    expect(a2.status).toBe('FAIL');
    expect(a2.message).toContain('single-file report');
    expect(suite.verdict).toBe('FAIL');
  });

  it('A2-5: the four required anchors are transcribed exactly as §6.2 names them', () => {
    expect(REQUIRED_ANCHORS.map((a) => a.label)).toEqual([
      'src/config.ts:64',
      '.env.example:27',
      'Dockerfile:[36,44]',
      'src/api/server.ts:84',
    ]);
    // The Dockerfile anchor is a RANGE, not a point — §6.2 says "a `Dockerfile`
    // line in [36,44]".
    expect(REQUIRED_ANCHORS[2]!.line).toEqual({ kind: 'range', lo: 36, hi: 44 });
  });
});

describe('citation matcher', () => {
  it('C1: component-aligned suffixes only', () => {
    expect(pathSuffixes('src/api/server.ts')).toEqual(['src/api/server.ts', 'api/server.ts', 'server.ts']);
  });

  it('C2: the root Dockerfile does NOT match inside src/dashboard/Dockerfile', () => {
    const hits = findCitations('see src/dashboard/Dockerfile:52 for the proxy', 'Dockerfile', 'strict');
    expect(hits).toEqual([]);
  });

  it('C3: a cited RANGE satisfies an exact required line it contains', () => {
    const m = matchAnchor(
      { path: 'src/api/server.ts', line: { kind: 'exact', line: 84 }, label: 'src/api/server.ts:84' },
      'mounted at src/api/server.ts:84-94 in front of every router',
      'strict'
    );
    expect(m.matched).toBe(true);
    expect(m.via!.lineStart).toBe(84);
    expect(m.via!.lineEnd).toBe(94);
  });

  it('C4: a cited line OUTSIDE the required range is reported as wrong-line, not as absent', () => {
    const m = matchAnchor(
      { path: 'Dockerfile', line: { kind: 'range', lo: 36, hi: 44 }, label: 'Dockerfile:[36,44]' },
      'Dockerfile:12 installs deps',
      'strict'
    );
    expect(m.matched).toBe(false);
    expect(m.wrongLine.map((c) => `${c.path}:${c.lineStart}`)).toEqual(['Dockerfile:12']);
  });

  it('C5: prose "line N" is TOLERANT-only, never STRICT', () => {
    const text = 'the `.env.example` line 27 ships an empty secret';
    expect(findCitations(text, '.env.example', 'strict')).toEqual([]);
    expect(findCitations(text, '.env.example', 'tolerant')).toHaveLength(1);
  });

  it('C6: findAllCitedFiles requires an explicit :line — a bare mention is not a citation', () => {
    expect(findAllCitedFiles('config.ts is where the default lives')).toEqual([]);
    expect(findAllCitedFiles('config.ts:64 is where the default lives')).toEqual(['config.ts']);
  });
});

describe('adapters', () => {
  it('D1: an artifact whose header disagrees with its body is REJECTED, not guessed at', () => {
    expect(() =>
      adaptRecordedAb({ prompt_mode: 'fixed', finding_count: 10, findings: [] }, 'bogus.json')
    ).toThrow(/internally inconsistent/);
  });

  itArms('D2: recorded artifacts carry NO structured citation chain — undefined, not []', () => {
    const set = loadArm('fixed');
    expect(set.findings[0]!.structuredCitations).toBeUndefined();
  });

  it('D3: live category is decoded from ruleId, which is where it actually lives', () => {
    expect(categoryFromRuleId('LLM-VS-auth-bypass')).toBe('auth-bypass');
    expect(categoryFromRuleId('BANDIT-B101')).toBeNull();
    expect(categoryFromRuleId(undefined)).toBeNull();
  });

  it('D4: live coalesced sentinels are decoded as ABSENT, not as real values', () => {
    // The controller serves `row.file_path || ''` and `row.line_number || 0`.
    const set = adaptLiveFindings(
      [{ id: 'x', scanner: 'llm-vuln-scan', severity: 'critical', filePath: '', lineNumber: 0, ruleId: 'LLM-VS-x' }],
      'live'
    );
    expect(set.findings[0]!.file).toBeNull();
    expect(set.findings[0]!.line).toBeNull();
  });

  it('D5: live severity is lowercase on the wire and is normalized upward', () => {
    const set = adaptLiveFindings(
      [{ id: 'x', scanner: 'llm-vuln-scan', severity: 'critical', filePath: 'a.ts', lineNumber: 1, ruleId: 'LLM-VS-a' }],
      'live'
    );
    expect(set.findings[0]!.severity).toBe('CRITICAL');
  });

  it('D6: the scan-target prefix is stripped so live paths compare against §6.2 paths', () => {
    expect(repoRelative('/scan-target/src/config.ts')).toBe('src/config.ts');
    expect(repoRelative('src/config.ts')).toBe('src/config.ts');
    // Never guesses at an unknown prefix.
    expect(repoRelative('/somewhere/else/src/config.ts')).toBe('/somewhere/else/src/config.ts');
  });

  it('D7: a live finding from another scanner is excluded by the filter', () => {
    const set = adaptLiveFindings(
      [
        { id: 'a', scanner: 'bandit', severity: 'critical', filePath: 'a.py', lineNumber: 1, ruleId: 'B101' },
        { id: 'b', scanner: 'llm-vuln-scan', severity: 'high', filePath: 'b.ts', lineNumber: 2, ruleId: 'LLM-VS-x' },
      ],
      'live'
    );
    expect(set.findings.map((f) => f.id)).toEqual(['b']);
  });
});

const FIXTURE_SKIP = fixtureSkipReason();
if (FIXTURE_SKIP) warnFixtureSkipped(FIXTURE_SKIP, 'must-find.test.ts G1');

describe('NFR-SB-D004 fixture guard', () => {
  // G1 alone needs the live checkout. G2/G3 are pure and always run.
  it.skipIf(FIXTURE_SKIP !== null)('G1: the live fixture checkout is at the pinned revision, clean, with every anchor file', () => {
    const res = checkFixture();
    const failed = res.checks.filter((c) => !c.ok).map((c) => c.message);
    expect(failed, 'fixture drift invalidates every §6.2 line-number assertion').toEqual([]);
    expect(res.observedSha).toBe(FIXTURE_PINNED_SHA);
    expect(res.ok).toBe(true);
  });

  it('G2: a non-existent fixture path fails LOUDLY rather than returning ok', () => {
    const res = checkFixture('/nonexistent/definitely/not/here');
    expect(res.ok).toBe(false);
    expect(res.checks[0]!.message).toContain('F1 FAIL');
  });

  it('G3: the repo URL is a `file://` URL — a bare path fails `repositoryUrl: z.string().url()`', () => {
    expect(FIXTURE_REPO_URL).toMatch(/^file:\/\/\/host-code\//);
    expect(() => new URL(FIXTURE_REPO_URL)).not.toThrow();
  });
});

describe('BRD §6.3 live gates — NOT_EVALUABLE without a live scan, never PASS', () => {
  it('L1: every live gate reports NOT_EVALUABLE when there is no scan record', () => {
    for (const r of [
      assertAc001(null, null),
      assertAc002Z1(null),
      assertAc002Z2(null),
      assertAc002Z3(undefined),
      assertAc002Z4(null, null),
      assertAc002ReadLog(null),
    ]) {
      expect(r.status, `${r.id} must not silently pass without a live scan`).toBe('NOT_EVALUABLE');
    }
  });

  it('L2: AC-002.Z1 fails a skipped row that carries a fabricated count (the Z.1 shape)', () => {
    // Appendix Z.1's two named rows: 8959994d (llm_budget_exhausted) and
    // e31d7b88 (no_llm_api_key), both reporting ~633 files while skipped.
    const scan: ProofScanRecord = {
      scanId: 'replay-8959994d',
      projectId: 'p',
      status: 'completed',
      score: 1000,
      duration: 1,
      scannersExecuted: [
        { scanner: 'llm-vuln-scan', success: true, skipped: true, skipReason: 'llm_budget_exhausted', evidence: { filesAnalyzed: 633 } },
      ],
    };
    const r = assertAc002Z1(scan);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('fabricated coverage');
  });

  it('L3: AC-002.Z2 fails a NON-skipped row whose count has no scanner provenance', () => {
    // The more damaging Z.1 case: skipped=false, success=true, filesAnalyzed=633,
    // zero findings — "a genuine semantic review of 633 files that legitimately
    // found nothing". The count is synthetic.
    const scan: ProofScanRecord = {
      scanId: 'replay-1bf8b13e',
      projectId: 'p',
      status: 'completed',
      score: 1000,
      duration: 1,
      scannersExecuted: [{ scanner: 'llm-vuln-scan', success: true, skipped: false, evidence: { filesAnalyzed: 633 } }],
    };
    const r = assertAc002Z2(scan);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('inferred on their behalf');
  });

  it('L4: the WITHDRAWN AC-002 would have PASSED that same unfixed row — which is why it was replaced', () => {
    // Appendix Z.2: "AC-002 (old, INVALID): `filesScanned > 0` for `llm-vuln-scan`
    // — passes on a completely unfixed build, because the unfixed build reports 633."
    // Encoded as a test so the replacement can never be quietly undone.
    const unfixedFilesScanned = 633;
    expect(unfixedFilesScanned > 0).toBe(true); // old AC-002: PASS on the defect
    const scan: ProofScanRecord = {
      scanId: 'replay-1bf8b13e',
      projectId: 'p',
      status: 'completed',
      score: 1000,
      duration: 1,
      scannersExecuted: [{ scanner: 'llm-vuln-scan', success: true, skipped: false, evidence: { filesAnalyzed: 633 } }],
    };
    // new AC-002: FAIL on the same input.
    expect(assertAc002Z2(scan).status).toBe('FAIL');
  });

  it('L5: AC-002.Z3 fails the `filesAnalyzed || 0` coercion shape on the REST surface', () => {
    const rows = [{ scanner: 'llm-vuln-scan', coverageState: 'not_measured', filesScanned: 0 }];
    const r = assertAc002Z3(rows);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('collapsing "not measured" into "measured zero"');
  });

  it('L6: AC-002.Z3 passes when a not-measured row omits the key entirely', () => {
    const rows = [{ scanner: 'llm-vuln-scan', coverageState: 'not_measured', evidence: {} }];
    expect(assertAc002Z3(rows).status).toBe('PASS');
  });

  it('L7: AC-001 does NOT accept a null score as satisfying "<=600"', () => {
    const set: ProofFindingSet = {
      sourceLabel: 's',
      sourceKind: 'live-scan',
      arm: 'fixed',
      findings: [
        { id: 'f', file: 'src/api/middleware/auth.ts', line: 31, category: 'auth-bypass', severity: 'CRITICAL', title: '', description: '', exploitScenario: 'x', raw: {} },
      ],
    };
    const scan: ProofScanRecord = { scanId: 's', projectId: 'p', status: 'completed', score: null, duration: 1, scannersExecuted: [] };
    const r = assertAc001(set, scan);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('NO score (null)');
  });

  it('L8: AC-002.RL fails when the read log is absent — a count cannot answer reachability', () => {
    const scan: ProofScanRecord = {
      scanId: 's',
      projectId: 'p',
      status: 'completed',
      score: 500,
      duration: 1,
      scannersExecuted: [{ scanner: 'llm-vuln-scan', success: true, evidence: { filesAnalyzed: 12 } }],
    };
    const r = assertAc002ReadLog(scan);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('cannot answer "was the Dockerfile reached"');
  });

  it('L9: AC-002.RL fails when a §3.4.1 class present in the fixture was never read', () => {
    const scan: ProofScanRecord = {
      scanId: 's',
      projectId: 'p',
      status: 'completed',
      score: 500,
      duration: 1,
      scannersExecuted: [
        {
          scanner: 'llm-vuln-scan',
          success: true,
          // Source read, deployment artifacts never reached — the exact blindness
          // §3.4.1 exists to close.
          evidence: { filesAnalyzed: 2, filesReadLog: ['src/config.ts', 'src/api/middleware/auth.ts'] },
        },
      ],
    };
    const r = assertAc002ReadLog(scan);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('Dockerfile(s)');
    expect(r.message).toContain('.env / .env.example');
  });

  it('L10: AC-002.RL passes when every fixture-present §3.4.1 class appears in the log', () => {
    const scan: ProofScanRecord = {
      scanId: 's',
      projectId: 'p',
      status: 'completed',
      score: 500,
      duration: 1,
      scannersExecuted: [
        {
          scanner: 'llm-vuln-scan',
          success: true,
          evidence: {
            filesAnalyzed: 5,
            filesReadLog: ['Dockerfile', '.env.example', 'src/config.ts', 'package.json', 'src/dashboard/Dockerfile'],
          },
        },
      ],
    };
    const r = assertAc002ReadLog(scan);
    expect(r.status).toBe('PASS');
  });

  it('L11: AC-002.Z4 fails a zero-finding llm-vuln-scan — the Appendix Z.1 historical shape', () => {
    const scan: ProofScanRecord = {
      scanId: 's',
      projectId: 'p',
      status: 'completed',
      score: 1000,
      duration: 1,
      scannersExecuted: [
        { scanner: 'llm-vuln-scan', success: true, evidence: { filesAnalyzed: 3, coverageSource: 'scanner', filesReadLog: ['a', 'b', 'c'] } },
      ],
    };
    const empty: ProofFindingSet = { sourceLabel: 's', sourceKind: 'live-scan', arm: 'fixed', findings: [] };
    const r = assertAc002Z4(scan, empty);
    expect(r.status).toBe('FAIL');
    expect(r.message).toContain('0 findings on the pinned fixture');
  });

  it('L12: AC-002.Z4 rejects a silent truncation but accepts a recorded one', () => {
    const findings: ProofFindingSet = {
      sourceLabel: 's',
      sourceKind: 'live-scan',
      arm: 'fixed',
      findings: [{ id: 'f', file: 'a.ts', line: 1, category: 'x', severity: 'HIGH', title: '', description: '', exploitScenario: '', raw: {} }],
    };
    const silent: ProofScanRecord = {
      scanId: 's', projectId: 'p', status: 'completed', score: 500, duration: 1,
      scannersExecuted: [{ scanner: 'llm-vuln-scan', success: true, evidence: { filesAnalyzed: 50, coverageSource: 'scanner', filesReadLog: ['a', 'b'], scanScope: 'reviewed the repo' } }],
    };
    expect(assertAc002Z4(silent, findings).message).toContain('silent truncation');

    const recorded: ProofScanRecord = {
      ...silent,
      scannersExecuted: [{ scanner: 'llm-vuln-scan', success: true, evidence: { filesAnalyzed: 50, coverageSource: 'scanner', filesReadLog: ['a', 'b'], scanScope: 'read log truncated at 2 of 50 paths' } }],
    };
    expect(assertAc002Z4(recorded, findings).status).toBe('PASS');
  });

  it('L13: AC-002.Z4 is NOT_EVALUABLE — never FAIL — on the INC-N fail-closed shape', () => {
    // The row the guard now produces. `pipeline.ts` strips `filesAnalyzed`,
    // `coverageSource` AND `filesReadLog` from any row with `skipped === true`, so
    // the persisted row carries NONE of them — which fired THREE of this gate's
    // failure clauses at once and reported FAIL on CORRECT behaviour.
    //
    // NOT_EVALUABLE is the honest verdict: nothing was demonstrated (so not PASS)
    // and nothing is broken (so not FAIL). The analyzer declined to review.
    const scan: ProofScanRecord = {
      scanId: 's',
      projectId: 'p',
      status: 'completed',
      score: 600,
      duration: 1,
      scannersExecuted: [
        {
          scanner: 'llm-vuln-scan',
          success: true,
          skipped: true,
          skipReason: 'llm_no_files_read',
          evidence: { scanScope: '2 focus area(s) reviewed; 0 file(s) read; no findings sourced' },
        },
      ],
    };
    const empty: ProofFindingSet = { sourceLabel: 's', sourceKind: 'live-scan', arm: 'fixed', findings: [] };
    const r = assertAc002Z4(scan, empty);
    expect(r.status).toBe('NOT_EVALUABLE');
    expect(r.message).toMatch(/fail-closed|declined/i);
  });

  it('L15: AC-002.Z4 is NOT_EVALUABLE on the INC-N all-fabricated shape too', () => {
    // The second refusal state, added when the first fix was found to have no
    // terminal state for it. It also rides `skipped: true`, so `pipeline.ts`
    // strips the count and the read log and this gate would otherwise fire three
    // failure clauses on an analyzer that behaved correctly — reporting FAIL on
    // the fix. The message must name THIS state, not the fail-closed one: the two
    // send the operator to different checks.
    const scan: ProofScanRecord = {
      scanId: 's',
      projectId: 'p',
      status: 'completed',
      score: 600,
      duration: 1,
      scannersExecuted: [
        {
          scanner: 'llm-vuln-scan',
          success: true,
          skipped: true,
          skipReason: 'llm_all_paths_fabricated',
          evidence: { scanScope: 'Static LLM review across 2 focus area(s); 3 file(s) read' },
        },
      ],
    };
    const empty: ProofFindingSet = { sourceLabel: 's', sourceKind: 'live-scan', arm: 'fixed', findings: [] };
    const r = assertAc002Z4(scan, empty);
    expect(r.status).toBe('NOT_EVALUABLE');
    expect(r.message).toMatch(/does not contain|fabricat/i);
  });

  it('L14: AC-002.Z4 FAILS the confabulation shape — findings with no sourced reads', () => {
    // THE HOLE THAT LET PROOF RUN 1 PASS THIS GATE. `readLogLength: 0` with
    // `findingCount: 34` satisfied every clause the gate had: the row was not
    // skipped, it declared a number, and it produced findings. Findings emitted
    // against an empty read log are not a measurement — they are confabulation.
    const findings: ProofFindingSet = {
      sourceLabel: 's',
      sourceKind: 'live-scan',
      arm: 'fixed',
      findings: [{ id: 'f', file: 'src/config/index.js', line: 1, category: 'x', severity: 'CRITICAL', title: '', description: '', exploitScenario: '', raw: {} }],
    };
    const emptyLog: ProofScanRecord = {
      scanId: 's', projectId: 'p', status: 'completed', score: 600, duration: 1,
      scannersExecuted: [
        { scanner: 'llm-vuln-scan', success: true, evidence: { filesAnalyzed: 0, coverageSource: 'scanner', filesReadLog: [] } },
      ],
    };
    const r = assertAc002Z4(emptyLog, findings);
    expect(r.status).toBe('FAIL');
    expect(r.message).toMatch(/confabulation/i);

    // And the same verdict when the read log is ABSENT rather than empty — the
    // live pre-fix row shape. Without this arm the gate could be satisfied by
    // simply omitting the log.
    const absentLog: ProofScanRecord = {
      ...emptyLog,
      scannersExecuted: [
        { scanner: 'llm-vuln-scan', success: true, evidence: { filesAnalyzed: 633 } },
      ],
    };
    expect(assertAc002Z4(absentLog, findings).status).toBe('FAIL');
    expect(assertAc002Z4(absentLog, findings).message).toMatch(/confabulation/i);
  });
});

describe('diagnostics are diagnostics', () => {
  itArms('X1: diagnostic results are prefixed DIAG- and can never be mistaken for graded ones', () => {
    const diags = diagnoseRelaxedSubject(loadArm('shipped'));
    expect(diags.length).toBe(2);
    for (const d of diags) {
      expect(d.id.startsWith('DIAG-')).toBe(true);
      expect(d.message).toContain('[DIAGNOSTIC, NOT GRADED]');
    }
  });

  itArms('X2: diagnostics do not appear in the graded suite', () => {
    const suite = runMustFindSuite(loadArm('shipped'));
    expect(suite.results.every((r) => !r.id.startsWith('DIAG-'))).toBe(true);
  });
});
