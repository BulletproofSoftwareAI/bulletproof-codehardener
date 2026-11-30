/**
 * CISO follow-up C1 (docs/security/CISO-rereview-req-sb-061-2026-08-15.md:565, :616)
 * — THE `evidence.filesAnalyzed` SEMANTIC AUDIT, ACROSS THE WHOLE FLEET.
 *
 * ── What C1 asked ───────────────────────────────────────────────────────────
 * "`evidence.filesAnalyzed` semantics — `vale.ts` / `pitest.ts` were touched in
 *  `ba3e784d`; not re-audited across the remaining ~50 scanners this pass."
 * Condition 4: "Complete the `evidence.filesAnalyzed` semantic audit across the
 *  remaining scanners, or gate the numerator on an explicit allowlist."
 *
 * ── Why the number's MEANING is load-bearing ────────────────────────────────
 * `assessZeroCoverage` (quality-score.ts:896) computes the REQ-SB-061 hard-FAIL
 * verdict from three quantities derived from `evidence.filesAnalyzed`:
 *
 *     zeroCoverage = measuredAnalyzers > 0 && measuredTotal === 0 && filesPresent > 0
 *                    └ how many analyzers └ NUMERATOR      └ DENOMINATOR (max, incl.
 *                      reported a count                       the `_file_inventory` row)
 *
 * `measuredTotal` is a SUM over every analyzer the classifier calls `measured`.
 * A sum is only meaningful if its terms share a unit. Nothing in the chain
 * enforces that unit:
 *
 *   scanner emits evidence.filesAnalyzed        ← ~35 independent implementations
 *     → applyFileInventoryCounts (pipeline.ts)
 *          stamps coverageSource:'scanner' iff  FILES_ANALYZED_READ_COUNT_SCANNERS
 *          .has(scanner) && success && !skipped &&
 *          Number.isInteger(n) && 0 <= n <= inventory.totalFiles
 *          ── the first conjunct is the 2026-08-17 fix; the rest is what was there.
 *     → classifyCoverage (coverage-state.ts:70)  → { coverageState:'measured', filesScanned:n }
 *     → assessZeroCoverage                        → numerator / denominator / verdict
 *     → calculateQualityScore                     → ceiling 600 + qualityLevel 'unknown'
 *
 * The gate WAS a PLAUSIBILITY test only. It could not tell 412 files from 412 npm
 * packages, so any integer <= inventory.totalFiles was admitted as file coverage.
 *
 * ── FIXED 2026-08-17, on operator ratification ─────────────────────────────
 * Condition 4's own alternative — "gate the numerator on an explicit allowlist" —
 * is now implemented at `applyFileInventoryCounts` as
 * `FILES_ANALYZED_READ_COUNT_SCANNERS` (pipeline.ts). The classification below is
 * the allowlist: this suite DERIVES the expected set from `SEMANTICS` and compares
 * it against the production export, so the two cannot drift in either direction.
 * A scanner absent from the allowlist has its `filesAnalyzed` demoted to ABSENT,
 * exactly as an implausible value already was, and exactly as `ba3e784d` demoted
 * `vale`/`pitest` at source. The two RESIDUALs this suite used to pin (C1-R1: a
 * package count SUPPRESSING a true hard FAIL; C1-R2: an artifact count of 0
 * MANUFACTURING one) are closed, and the arms that pinned them now execute the
 * post-fix verdicts instead.
 *
 * ── THE CLASSIFICATION (every module that writes the field, 2026-08-16) ─────
 *
 * | Module                | Expression                                   | Kind              | Unit                       |
 * |-----------------------|----------------------------------------------|-------------------|----------------------------|
 * | bandit.ts:119         | `metricKeys.length \|\| undefined`           | read-count        | files Bandit parsed        |
 * | eslint-security.ts:131| `eslintResults.length`                       | read-count        | files ESLint linted        |
 * | gosec.ts:126          | `stats.files \|\| undefined`                 | read-count        | files gosec parsed         |
 * | opengrep.ts:122       | `totalFilesScanned \|\| undefined`           | read-count        | files (hand-synced `find`) |
 * | gitleaks.ts:130       | `totalFilesScanned \|\| undefined`           | read-count        | files (hand-synced `find`) |
 * | scancode.ts:247       | `totalFiles`                                 | read-count        | files ScanCode read        |
 * | checkov.ts:128        | `uniqueFiles.size` (passed+failed checks)    | read-count        | IaC files checked          |
 * | dockle.ts:268         | `dockerfileList.length`                      | read-count        | Dockerfiles read           |
 * | hadolint.ts:112       | `dockerfileList.length`                      | read-count        | Dockerfiles read           |
 * | dotenv-linter.ts:91   | `envFiles.length`                            | read-count        | .env files linted          |
 * | kube-linter.ts:122,188| `manifestCount` / `filesScanned`             | read-count        | K8s manifests read         |
 * | kubeconform.ts:207    | `uniqueFiles.size`                           | read-count        | manifest files validated   |
 * | spectral.ts:156       | `specFiles.length`                           | read-count        | spec files linted          |
 * | stryker.ts:294        | `Object.keys(report.files).length`           | read-count        | files Stryker instrumented |
 * | jest.ts:291           | `report.numTotalTestSuites`                  | read-count        | test files executed        |
 * | pytest.ts:294         | unique nodeid file component                 | read-count        | test files executed        |
 * | keploy.ts:842         | `sourceFiles.length + testFiles.length`      | read-count        | files Keploy read          |
 * | gatling.ts:210        | `resultFiles.length`                         | read-count        | Gatling artefacts parsed   |
 * | package-validator:279 | `lockfiles.length`                           | read-count        | lockfiles parsed           |
 * | deepeval.ts:754,773   | per-file counter                             | read-count        | source files read          |
 * | threatmodel.ts:546,561| per-file counter                             | read-count        | source files read          |
 * | llm-threatmodel:748   | `agent.filesRead.length` (omitted when 0)    | read-count        | files the agent read       |
 * | llm-vuln-scan:1941    | `filesRead.size`                             | read-count        | files the agent read       |
 * |-----------------------|----------------------------------------------|-------------------|----------------------------|
 * | syft.ts:192           | `totalPackages` (`artifacts.length`)         | ARTIFACT-COUNT ✗  | SBOM packages              |
 * | cdxgen.ts:206         | `components.length`                          | ARTIFACT-COUNT ✗  | SBOM components            |
 * | trivy.ts:225          | `scannedTargets.length`                      | ARTIFACT-COUNT ✗  | Trivy `Results[].Target`   |
 * | grype.ts:180          | `uniquePackages.size \|\| undefined`         | ARTIFACT-COUNT ✗  | VULNERABLE packages        |
 * |-----------------------|----------------------------------------------|-------------------|----------------------------|
 * | aflpp.ts:329          | literal `1`                                  | CONSTANT-ONE ✗    | "the fuzzed binary"        |
 * | cargo-audit.ts:145    | literal `1`                                  | CONSTANT-ONE ✗    | "the Cargo.lock"           |
 * | schemathesis.ts:299   | literal `1`                                  | CONSTANT-ONE ✗    | "the spec file"            |
 * |-----------------------|----------------------------------------------|-------------------|----------------------------|
 * | phpstan.ts:125        | `Object.keys(result.files) \|\| undefined`   | ISSUE-PROXY ~     | files WITH errors          |
 * | selenium-gen.ts:429   | unique `file` of CA-005 endpoints            | DERIVED ~         | files another module named |
 * |-----------------------|----------------------------------------------|-------------------|----------------------------|
 * | pipeline.ts (audit row)| `inventory.totalFiles` on `_file_inventory`  | audit-row         | DENOMINATOR (not numerator)|
 * | axe-core, c8, dalfox, ffuf, fast-check, giskard, hypothesis, lychee, mutmut, ruff, socket, sqlmap
 * |                       | literal `undefined`                          | absent            | not measured — correct     |
 * | vale.ts, pitest.ts    | REMOVED in `ba3e784d`                        | absent            | the C1 precedent           |
 *
 * ── VERDICT: the WRITERS are still not uniform. The CONSUMER is now safe. ───
 * Nine modules across five kinds still write a number that is not a count of
 * files they read. Nothing was changed at those nine sources — deleting the field
 * from `syft` would also delete the honest package total from the operator's
 * evidence — so `kind` below stays the load-bearing classification. What changed
 * is that only the `read-count` majority now reaches the numerator.
 *
 * ── WHAT THIS SUITE DOES ────────────────────────────────────────────────────
 * It is the single source of truth for the classification, and the drift guard on
 * BOTH halves of the fix: that every module writing the field is classified, and
 * that `FILES_ANALYZED_READ_COUNT_SCANNERS` in pipeline.ts is exactly the
 * `read-count` subset of it. A scanner added to the allowlist without a
 * classification, or reclassified without the allowlist following, goes RED.
 *
 * Non-vacuity is structural, not asserted: every behavioural arm below runs the
 * REAL `applyFileInventoryCounts`, the REAL `fileInventoryAuditRow`, the REAL
 * `classifyCoverage` and the REAL `calculateQualityScore` over evidence objects
 * transcribed from the scanner sources, and every arm has a CONTROL that differs
 * in exactly one row and produces the opposite verdict.
 */

import { describe, it, expect, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  applyFileInventoryCounts,
  fileInventoryAuditRow,
  FILES_ANALYZED_READ_COUNT_SCANNERS,
  type FileInventory,
} from './pipeline.js';
import { classifyCoverage } from '../reports/coverage-state.js';
import { calculateQualityScore } from '../assurance/quality-score.js';
import { toExecutedEntry } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn(),
  }),
}));

// ---------------------------------------------------------------------------
// The table, as data. The docblock above is the human-readable rendering of it;
// this is the machine-checkable one, and the drift guard below proves the two
// cover exactly the set of modules that actually write the field.
// ---------------------------------------------------------------------------

type FilesAnalyzedKind =
  /** A count of files this analyzer itself opened on the scan target. */
  | 'read-count'
  /** A count of something that is NOT a file on the target (packages, components, tool targets). */
  | 'artifact-count'
  /** A hard-coded `1` standing in for "the one artefact I was pointed at". */
  | 'constant-one'
  /** A count of files that HAD findings — understates, and is 0 on a clean result. */
  | 'issue-proxy'
  /** Files named by ANOTHER module's output, not files this analyzer read. */
  | 'derived'
  /** Writes the key as literal `undefined`: an explicit "not measured". */
  | 'absent'
  /** The `_file_inventory` pseudo-row: the DENOMINATOR, excluded from the numerator. */
  | 'audit-row';

interface SemanticRecord {
  kind: FilesAnalyzedKind;
  /** What one unit of this number actually is. */
  unit: string;
  /**
   * True when the module can emit a MEASURED (success, not skipped) numeric 0.
   * A measured 0 is a vote FOR the REQ-SB-061 hard FAIL, so a `0` that means
   * "not applicable" rather than "I read nothing" is the vale/pitest defect.
   */
  measuredZeroReachable: boolean;
  /**
   * Is this module's contribution to `assessZeroCoverage`'s SUM unit-compatible
   * with the sum's other terms?
   *
   * True for every row since the C1 fix (ratified 2026-08-17). It is true for the
   * nine non-`read-count` modules NOT because their writers changed — they still
   * emit packages, components and literal `1`s — but because
   * `FILES_ANALYZED_READ_COUNT_SCANNERS` excludes them, so they contribute no term
   * at all. `kind` is what carries the distinction and what the allowlist is
   * derived from; this field records the consequence. A row that is
   * `consistent: true` while its `kind` is not `read-count` is therefore an
   * assertion ABOUT THE GATE, and the arm below checks it against the gate.
   */
  consistent: boolean;
}

const SEMANTICS: Record<string, SemanticRecord> = {
  // ---- read-counts: consistent with the consumer ---------------------------
  'bandit.ts':            { kind: 'read-count', unit: 'files Bandit parsed',         measuredZeroReachable: false, consistent: true },
  'eslint-security.ts':   { kind: 'read-count', unit: 'files ESLint linted',         measuredZeroReachable: true,  consistent: true },
  'gosec.ts':             { kind: 'read-count', unit: 'files gosec parsed',          measuredZeroReachable: false, consistent: true },
  'opengrep.ts':          { kind: 'read-count', unit: 'source files found',          measuredZeroReachable: false, consistent: true },
  'gitleaks.ts':          { kind: 'read-count', unit: 'files found',                 measuredZeroReachable: false, consistent: true },
  'scancode.ts':          { kind: 'read-count', unit: 'files ScanCode read',         measuredZeroReachable: true,  consistent: true },
  'checkov.ts':           { kind: 'read-count', unit: 'IaC files checked',           measuredZeroReachable: true,  consistent: true },
  'dockle.ts':            { kind: 'read-count', unit: 'Dockerfiles read',            measuredZeroReachable: false, consistent: true },
  'hadolint.ts':          { kind: 'read-count', unit: 'Dockerfiles read',            measuredZeroReachable: false, consistent: true },
  'dotenv-linter.ts':     { kind: 'read-count', unit: '.env files linted',           measuredZeroReachable: false, consistent: true },
  'kube-linter.ts':       { kind: 'read-count', unit: 'K8s manifests read',          measuredZeroReachable: false, consistent: true },
  'kubeconform.ts':       { kind: 'read-count', unit: 'manifest files validated',    measuredZeroReachable: false, consistent: true },
  'spectral.ts':          { kind: 'read-count', unit: 'spec files linted',           measuredZeroReachable: false, consistent: true },
  'stryker.ts':           { kind: 'read-count', unit: 'files Stryker instrumented',  measuredZeroReachable: true,  consistent: true },
  'jest.ts':              { kind: 'read-count', unit: 'test files executed',         measuredZeroReachable: true,  consistent: true },
  'pytest.ts':            { kind: 'read-count', unit: 'test files executed',         measuredZeroReachable: true,  consistent: true },
  'keploy.ts':            { kind: 'read-count', unit: 'source+test files read',      measuredZeroReachable: true,  consistent: true },
  'gatling.ts':           { kind: 'read-count', unit: 'Gatling artefacts parsed',    measuredZeroReachable: false, consistent: true },
  'package-validator.ts': { kind: 'read-count', unit: 'lockfiles parsed',            measuredZeroReachable: false, consistent: true },
  'deepeval.ts':          { kind: 'read-count', unit: 'source files read',           measuredZeroReachable: true,  consistent: true },
  'threatmodel.ts':       { kind: 'read-count', unit: 'source files read',           measuredZeroReachable: true,  consistent: true },
  'llm-threatmodel.ts':   { kind: 'read-count', unit: 'files the agent read',        measuredZeroReachable: false, consistent: true },
  'llm-vuln-scan.ts':     { kind: 'read-count', unit: 'files the agent read',        measuredZeroReachable: true,  consistent: true },

  // ---- NOT files. Written as before; DEMOTED by the allowlist since 2026-08-17.
  'syft.ts':              { kind: 'artifact-count', unit: 'SBOM packages',                measuredZeroReachable: true,  consistent: true },
  'cdxgen.ts':            { kind: 'artifact-count', unit: 'SBOM components',              measuredZeroReachable: true,  consistent: true },
  'trivy.ts':             { kind: 'artifact-count', unit: 'Trivy Results[].Target',       measuredZeroReachable: true,  consistent: true },
  'grype.ts':             { kind: 'artifact-count', unit: 'vulnerable packages',          measuredZeroReachable: false, consistent: true },
  'aflpp.ts':             { kind: 'constant-one',   unit: 'the fuzzed binary',            measuredZeroReachable: false, consistent: true },
  'cargo-audit.ts':       { kind: 'constant-one',   unit: 'the Cargo.lock',               measuredZeroReachable: false, consistent: true },
  'schemathesis.ts':      { kind: 'constant-one',   unit: 'the spec file',                measuredZeroReachable: false, consistent: true },
  'phpstan.ts':           { kind: 'issue-proxy',    unit: 'files WITH PHPStan errors',    measuredZeroReachable: false, consistent: true },
  'selenium-gen.ts':      { kind: 'derived',        unit: 'files named by CA-005',        measuredZeroReachable: true,  consistent: true },

  // ---- the denominator, and the explicit non-measurements ------------------
  'pipeline.ts':          { kind: 'audit-row', unit: 'inventory.totalFiles', measuredZeroReachable: true, consistent: true },
  'axe-core.ts':          { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'c8.ts':                { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'dalfox.ts':            { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'fast-check.ts':        { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'ffuf.ts':              { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'giskard.ts':           { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'hypothesis.ts':        { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'lychee.ts':            { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'mutmut.ts':            { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'ruff.ts':              { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'socket.ts':            { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
  'sqlmap.ts':            { kind: 'absent', unit: 'n/a', measuredZeroReachable: false, consistent: true },
};

const SCANNER_DIR = new URL('.', import.meta.url).pathname;

/**
 * Modules that mention `filesAnalyzed` only in PROSE — the field is not written,
 * and the mention exists to record why. Enumerated rather than pattern-matched so
 * that a module quietly starting to WRITE the field cannot hide behind a comment.
 */
const PROSE_ONLY = new Set([
  'llm-verifier.ts',      // ":797 — this stage never sets `filesAnalyzed`"
  'scan-exclusions.ts',   // ":12-13 — names opengrep/gitleaks as the hand-synced counters"
  'scan-target-files.ts', // ":283-285 — the filesReadLog <-> filesAnalyzed truncation rule"
  'vale.ts',              // ":147  — ba3e784d removed the write. The C1 precedent."
  'pitest.ts',            // ":219  — ba3e784d removed the write. The C1 precedent."
]);

/** A source line that is prose, not code. */
function isComment(line: string): boolean {
  const t = line.trim();
  return t.startsWith('*') || t.startsWith('//') || t.startsWith('/*');
}

/**
 * Every non-test module in the scanners directory that WRITES `filesAnalyzed`,
 * split by whether the written value is the literal `undefined`.
 *
 * Matches `filesAnalyzed:` (property) and `filesAnalyzed,` (shorthand). Local
 * variable declarations (`let filesAnalyzed = 0`) and increments are not writes
 * to the evidence object and are deliberately not matched.
 */
function scanProducers(): { active: Set<string>; absent: Set<string>; prose: Set<string> } {
  const active = new Set<string>();
  const absent = new Set<string>();
  const prose = new Set<string>();

  for (const file of readdirSync(SCANNER_DIR)) {
    if (!file.endsWith('.ts') || file.endsWith('.test.ts')) continue;
    const src = readFileSync(join(SCANNER_DIR, file), 'utf8');
    if (!src.includes('filesAnalyzed')) continue;

    let sawWrite = false;
    let sawNonUndefinedWrite = false;
    for (const line of src.split('\n')) {
      if (isComment(line)) continue;
      const m = /\bfilesAnalyzed\s*([:,])(.*)$/.exec(line);
      if (!m) continue;
      // The destructure in `applyFileInventoryCounts` renames the key away; it is a
      // READ (a strip), not a write of a coverage claim.
      if (/filesAnalyzed:\s*_/.test(line)) continue;
      sawWrite = true;
      if (m[1] === ',' || !/^\s*undefined\s*,?\s*$/.test(m[2])) sawNonUndefinedWrite = true;
    }

    if (!sawWrite) prose.add(file);
    else if (sawNonUndefinedWrite) active.add(file);
    else absent.add(file);
  }
  return { active, absent, prose };
}

// ---------------------------------------------------------------------------
// 1. DRIFT GUARD — the classification covers the fleet, and nothing else.
// ---------------------------------------------------------------------------

describe('C1 — the classification covers every module that writes filesAnalyzed', () => {
  const { active, absent, prose } = scanProducers();

  it('is non-vacuous: the sweep really finds the fleet', () => {
    // If the regex or the directory ever stops matching, every assertion below
    // becomes a comparison of two empty sets. This is the arm that refuses that.
    expect(active.size).toBeGreaterThanOrEqual(30);
    expect(absent.size).toBeGreaterThanOrEqual(10);
    for (const known of ['syft.ts', 'trivy.ts', 'opengrep.ts', 'llm-vuln-scan.ts', 'pipeline.ts']) {
      expect(active.has(known)).toBe(true);
    }
    for (const known of ['ruff.ts', 'sqlmap.ts', 'mutmut.ts']) {
      expect(absent.has(known)).toBe(true);
    }
  });

  it('every WRITER is classified — a new or changed producer goes RED here', () => {
    const classified = new Set(Object.keys(SEMANTICS));
    const unclassified = [...active, ...absent].filter((f) => !classified.has(f)).sort();
    expect(
      unclassified,
      'A module now writes evidence.filesAnalyzed and is not in SEMANTICS. Read what ' +
      'the number actually counts and classify it before this ships: an unclassified ' +
      'count is summed into the REQ-SB-061 numerator regardless of its unit.'
    ).toEqual([]);
  });

  it('every CLASSIFIED module still writes the field — a stale row goes RED here', () => {
    const stale = Object.keys(SEMANTICS)
      .filter((f) => !active.has(f) && !absent.has(f))
      .sort();
    expect(stale, 'SEMANTICS names a module that no longer writes filesAnalyzed.').toEqual([]);
  });

  it('the kind recorded matches whether the module writes a real value', () => {
    for (const file of absent) {
      expect(SEMANTICS[file].kind, `${file} writes literal undefined`).toBe('absent');
    }
    for (const file of active) {
      expect(SEMANTICS[file].kind, `${file} writes a real value`).not.toBe('absent');
    }
  });

  it('vale.ts and pitest.ts still carry NO write — the ba3e784d fix, pinned', () => {
    // The C1 precedent. `filesWithIssues.length` and `survivedByClass.size` were
    // removed because a perfect result made them 0 and voted for a hard FAIL.
    expect(prose.has('vale.ts')).toBe(true);
    expect(prose.has('pitest.ts')).toBe(true);
    expect([...prose].sort()).toEqual([...PROSE_ONLY].sort());
    // ...and the reason is still written down where the next editor will read it.
    expect(readFileSync(join(SCANNER_DIR, 'vale.ts'), 'utf8')).toContain('NOT a count of files analyzed');
    expect(readFileSync(join(SCANNER_DIR, 'pitest.ts'), 'utf8')).toContain('NOT a count of files analyzed');
  });

  it('records the verdict: nothing unit-incompatible reaches the numerator', () => {
    const inconsistent = Object.entries(SEMANTICS)
      .filter(([, r]) => !r.consistent)
      .map(([f]) => f)
      .sort();
    expect(inconsistent).toEqual([]);

    // ...and it holds by GATING, not because the nine writers were changed. These
    // nine still emit a non-file quantity; every one of them is excluded from the
    // allowlist, which is the only reason the sum is now well-defined. Frozen: a
    // tenth module joining them, or one of them being silently promoted, is RED.
    const notReadCounts = Object.entries(SEMANTICS)
      .filter(([, r]) => !['read-count', 'absent', 'audit-row'].includes(r.kind))
      .map(([f]) => f)
      .sort();
    expect(notReadCounts).toEqual([
      'aflpp.ts', 'cargo-audit.ts', 'cdxgen.ts', 'grype.ts', 'phpstan.ts',
      'schemathesis.ts', 'selenium-gen.ts', 'syft.ts', 'trivy.ts',
    ]);
    for (const file of notReadCounts) {
      expect(
        FILES_ANALYZED_READ_COUNT_SCANNERS.has(file.replace(/\.ts$/, '')),
        `${file} counts ${SEMANTICS[file].unit}, and the allowlist admits it into a sum of FILES`
      ).toBe(false);
    }

    // And the read-count majority is what remains — a bounded gate, not a rewrite.
    const readCounts = Object.values(SEMANTICS).filter((r) => r.kind === 'read-count');
    expect(readCounts.length).toBeGreaterThan(notReadCounts.length * 2);
  });

  // -------------------------------------------------------------------------
  // THE FIX'S OWN DRIFT GUARD (CISO C1 condition 4, ratified 2026-08-17).
  // `SEMANTICS` is the single source of truth; `FILES_ANALYZED_READ_COUNT_SCANNERS`
  // is the production copy. These arms are what make that claim true rather than
  // aspirational — a change to either side without the other goes RED here.
  // -------------------------------------------------------------------------

  it('the production allowlist IS the read-count classification, exactly', () => {
    const expected = Object.entries(SEMANTICS)
      .filter(([, r]) => r.kind === 'read-count')
      .map(([f]) => f.replace(/\.ts$/, ''))
      .sort();
    // Non-vacuity: an empty expectation would pass against an empty allowlist.
    expect(expected.length).toBe(23);
    expect(
      [...FILES_ANALYZED_READ_COUNT_SCANNERS].sort(),
      'pipeline.ts\'s allowlist and this classification have drifted. A name added to ' +
      'the allowlist without a `read-count` row admits an unaudited unit into the ' +
      'REQ-SB-061 numerator; a name removed here without the allowlist following ' +
      'leaves a demoted scanner still counting.'
    ).toEqual(expected);
  });

  it('every allowlisted NAME is a module that really writes the field under that name', () => {
    // The allowlist keys on `result.scanner`; `SEMANTICS` keys on the filename. The
    // whole mapping rests on the fleet's 1:1 convention (`syft.ts` self-names
    // `'syft'`), so the convention is asserted rather than assumed — an allowlist
    // entry naming a scanner that does not exist would be a silently dead rule.
    for (const name of FILES_ANALYZED_READ_COUNT_SCANNERS) {
      expect(active.has(`${name}.ts`), `${name} is allowlisted but ${name}.ts writes no count`).toBe(true);
      expect(
        readFileSync(join(SCANNER_DIR, `${name}.ts`), 'utf8'),
        `${name}.ts does not self-name as '${name}'`
      ).toContain(`scanner: '${name}'`);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. THE INVARIANT THAT DOES HOLD — one gate, one stamp, no scanner self-stamps.
// ---------------------------------------------------------------------------

describe('C1 — the provenance marker has exactly one writer', () => {
  it('`coverageSource: \'scanner\'` is stamped in pipeline.ts and nowhere else', () => {
    // This is the invariant the audit CONFIRMS, and it is what makes a future
    // semantic allowlist a one-file change rather than a fifty-file sweep.
    const backendSrc = join(SCANNER_DIR, '..', '..');
    const writes: string[] = [];
    const walk = (dir: string) => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name);
        if (e.isDirectory()) { walk(p); continue; }
        if (!e.name.endsWith('.ts') || e.name.endsWith('.test.ts')) continue;
        // consent-gate.test.ts writes a temporary fixture into src and deletes it
        // (__h2_fixture.ts) while other test files run: a listed file may be gone.
        let text: string;
        try { text = readFileSync(p, 'utf8'); } catch (err) { if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue; throw err; }
        text.split('\n').forEach((line, i) => {
          if (isComment(line)) return;
          if (/coverageSource:\s*'scanner'/.test(line)) writes.push(`${e.name}:${i + 1}`);
        });
      }
    };
    walk(backendSrc);

    // Non-vacuity: the walk found something, and the something is the two known sites.
    expect(writes.length).toBe(2);
    expect(writes.every((w) => w.startsWith('pipeline.ts:'))).toBe(true);
  });

  it('no scanner module stamps its own provenance', () => {
    for (const file of readdirSync(SCANNER_DIR)) {
      if (!file.endsWith('.ts') || file.endsWith('.test.ts') || file === 'pipeline.ts') continue;
      const src = readFileSync(join(SCANNER_DIR, file), 'utf8');
      const selfStamp = src
        .split('\n')
        .filter((l) => !isComment(l) && /coverageSource\s*:/.test(l));
      expect(selfStamp, `${file} sets coverageSource itself`).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. THE FIX, EXECUTED — the gate is plausibility AND semantics.
// ---------------------------------------------------------------------------

const INVENTORY_633: FileInventory = {
  totalFiles: 633, sourceFiles: 400,
  byExtension: { ts: 633 }, byLanguage: { 'JavaScript/TypeScript': 633 },
  status: 'ok', paths: [],
};

/** A scanner result in the shape the pipeline hands to `applyFileInventoryCounts`. */
function result(
  scanner: string,
  evidence: Record<string, unknown> | undefined,
  over: Partial<ScannerResult> = {}
): ScannerResult {
  return {
    scanner, success: true, findings: [], duration: 1,
    ...(evidence ? { evidence: evidence as ScannerResult['evidence'] } : {}),
    ...over,
  };
}

describe('C1 — the stamping gate now sees the unit', () => {
  it('412 files is measured; 412 packages, components and Trivy targets are not', () => {
    // Four evidence objects transcribed from four real scanners, differing only in
    // which quantity 412 is. Before the fix the gate admitted all four as file
    // coverage, because `Number.isInteger(412) && 412 <= 633` holds for all four.
    const [opengrep, syft, cdxgen, trivy] = applyFileInventoryCounts(
      [
        result('opengrep', { filesAnalyzed: 412, rulesEvaluated: 30 }),           // files
        result('syft',     { filesAnalyzed: 412, sbomPackages: [] }),             // packages
        result('cdxgen',   { filesAnalyzed: 412, rulesEvaluated: 0 }),            // components
        result('trivy',    { filesAnalyzed: 412, targetsAnalyzed: [] }),          // Trivy targets
      ],
      INVENTORY_633
    );

    // The one read-count survives, unchanged.
    expect(opengrep.evidence?.coverageSource).toBe('scanner');
    expect(classifyCoverage(opengrep)).toEqual({ coverageState: 'measured', filesScanned: 412 });

    // The three artefact counts are demoted to ABSENT — not to 0, which would be a
    // fabricated measurement voting for a hard FAIL (the `vale`/`pitest` defect).
    for (const r of [syft, cdxgen, trivy]) {
      expect(r.evidence?.coverageSource, `${r.scanner} was stamped`).toBeUndefined();
      expect('filesAnalyzed' in (r.evidence ?? {}), `${r.scanner} kept its count`).toBe(false);
      expect(classifyCoverage(r)).toEqual({ coverageState: 'not_measured' });
    }

    // The sibling quantities each scanner really measured are untouched — the fix
    // demotes a coverage CLAIM, it does not delete the scanner's own evidence.
    expect(syft.evidence?.sbomPackages).toEqual([]);
    expect(trivy.evidence?.targetsAnalyzed).toEqual([]);

    // Plausibility still rejects independently of semantics: an allowlisted
    // scanner reporting one more file than the target contains is still refused.
    const implausible = applyFileInventoryCounts(
      [result('opengrep', { filesAnalyzed: 634 })], // one more than the inventory
      INVENTORY_633
    );
    expect(implausible[0].evidence?.coverageSource).toBeUndefined();
    expect(classifyCoverage(implausible[0])).toEqual({ coverageState: 'not_measured' });
  });

  it('the demotion is by NAME, not by value — the same 412 passes or fails on who reported it', () => {
    // Non-vacuity in its sharpest form: identical evidence, identical inventory,
    // opposite verdicts, and the only difference is the scanner name.
    const evidence = { filesAnalyzed: 412 };
    for (const scanner of ['bandit', 'checkov', 'jest', 'llm-vuln-scan']) {
      const [r] = applyFileInventoryCounts([result(scanner, { ...evidence })], INVENTORY_633);
      expect(r.evidence?.filesAnalyzed, scanner).toBe(412);
    }
    for (const scanner of ['syft', 'grype', 'aflpp', 'phpstan', 'selenium-gen', 'cargo-audit']) {
      const [r] = applyFileInventoryCounts([result(scanner, { ...evidence })], INVENTORY_633);
      expect(r.evidence?.filesAnalyzed, scanner).toBeUndefined();
    }
  });
});

// ---------------------------------------------------------------------------
// 4. THE REAL CHAIN — pipeline stamping -> scan.queue entry shape -> scorer.
// ---------------------------------------------------------------------------

const NO_FINDINGS = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

/**
 * The production chain: `applyFileInventoryCounts` then `fileInventoryAuditRow`, in
 * that order, inside `runScanPipeline` — which is why the `_file_inventory` row never
 * traverses the gate — then `toExecutedEntry` in scan.queue.ts.
 */
function scoreScan(results: ScannerResult[], inventory: FileInventory) {
  const enriched = applyFileInventoryCounts(results, inventory);
  enriched.push(fileInventoryAuditRow(inventory));
  return calculateQualityScore(NO_FINDINGS, undefined, enriched.map(toExecutedEntry));
}

describe('C1 — the local toExecutedEntry copy has not drifted', () => {
  it('scan.queue.ts still maps evidence and the skip flags the scorer reads', () => {
    const src = readFileSync(join(SCANNER_DIR, '..', 'queue', 'scan.queue.ts'), 'utf8');
    expect(src).toContain('const toExecutedEntry = (r: ScannerResult) => ({');
    // CHANGED DELIBERATELY, gate (e) round 7, and disclosed rather than relaxed.
    // This line was `evidence: r.evidence || null,`. `evidence` is persisted into
    // the same `scans.scanners_executed` column as `error` and was going in
    // VERBATIM, while `ScanEvidence.configuration` interpolates the DAST target
    // URL — so a staging URL carrying userinfo credentials was written into the
    // row AND into the signed attestation predicate. It is now routed through
    // `redactEvidenceProse`, which redacts only the free-text prose fields and
    // passes `filesAnalyzed` / `coverageSource` / `filesReadLog` through untouched
    // — which is what THIS guard actually protects. The subject is unchanged:
    // evidence is still mapped, and the scorer still reads it.
    expect(src).toContain('evidence: redactEvidenceProse(r.evidence),');
    expect(src).toContain('skipped: r.skipped || false,');
    expect(src).toContain('success: r.success,');
  });
});

// ---------------------------------------------------------------------------
// C1-R1, CLOSED — an artifact count no longer SUPPRESSES a true hard FAIL.
//
// Was: RESIDUAL C1-R1, pinned 2026-08-16 at the shape it then had (blind scan +
// `syft filesAnalyzed: 412` → `false` / `excellent` / 1000). The scenario is kept
// verbatim; only the expected verdicts moved, so the record of what was fixed is
// the diff of this block rather than its deletion.
// ---------------------------------------------------------------------------

describe('C1-R1 CLOSED — a package count no longer defeats REQ-SB-061', () => {
  /**
   * The 0-of-N condition REQ-SB-061 exists to catch: every file-reading analyzer
   * in the `standard` profile measured 0 files out of 633 present. checkov
   * evaluated no checks (`uniqueFiles.size === 0`, checkov.ts:128 — no
   * `|| undefined` guard). Trivy is in the scan and also reports 0, but its number
   * was never a file count and no longer participates either way.
   */
  const blindAnalyzers = [
    result('checkov', { filesAnalyzed: 0, rulesEvaluated: 0 }),
    result('trivy',   { filesAnalyzed: 0, rulesEvaluated: 4 }),
  ];
  /** syft.ts:192 — `filesAnalyzed: totalPackages`. 412 npm packages, 0 files read. */
  const syftPackages = result('syft', { filesAnalyzed: 412, sbomPackages: [] });

  it('WITHOUT syft the scan hard-FAILs, exactly as the requirement intends', () => {
    const r = scoreScan(blindAnalyzers, INVENTORY_633);
    expect(r.coverage.zeroCoverage).toBe(true);
    expect(r.qualityLevel).toBe('unknown');
    expect(r.score).toBe(600);
    expect(r.coverage.explanation).toContain('ZERO COVERAGE');
    expect(r.coverage.explanation).toContain('hard FAIL');
  });

  it('WITH syft the SAME blind scan STILL hard-FAILs — the verdict survives', () => {
    const r = scoreScan([...blindAnalyzers, syftPackages], INVENTORY_633);

    // The assertion this block existed to invert. Before the allowlist these three
    // read `false` / `excellent` / 1000 / "Full coverage" on a scan that read nothing.
    expect(r.coverage.zeroCoverage).toBe(true);
    expect(r.qualityLevel).toBe('unknown');
    expect(r.score).toBe(600);
    expect(r.coverage.explanation).toContain('ZERO COVERAGE');
    expect(r.coverage.explanation).not.toContain('Full coverage');

    // syft's own evidence object is untouched — the demotion happens in the gate,
    // not at the source, so the operator still sees the 412 packages it really found.
    expect(syftPackages.evidence?.filesAnalyzed).toBe(412);
    expect(SEMANTICS['syft.ts'].kind).toBe('artifact-count');
    expect(SEMANTICS['syft.ts'].unit).toBe('SBOM packages');

    // ...and syft is NOT among the analyzers named as having read nothing. It is
    // not_measured, which is a different and honest statement.
    expect(r.coverage.gaps.some(
      (g) => g.scanner === 'syft' && g.reason === 'zero_files_measured'
    )).toBe(false);
  });

  it('the ba3e784d-shaped remedy reaches the identical verdict', () => {
    // Equivalence check on the two closable shapes: dropping the count at SOURCE
    // (what `ba3e784d` did to vale/pitest) and demoting it at the GATE (what the
    // allowlist does) must be indistinguishable downstream. If they ever diverge,
    // the gate is doing something the source fix would not.
    const syftHonest = result('syft', {
      scanScope: 'SBOM of 412 packages across 1 language(s): javascript',
      sbomPackages: [],
    });
    const atSource = scoreScan([...blindAnalyzers, syftHonest], INVENTORY_633);
    const atGate = scoreScan([...blindAnalyzers, syftPackages], INVENTORY_633);
    expect(atSource.coverage.zeroCoverage).toBe(true);
    expect(atSource.qualityLevel).toBe('unknown');
    expect(atSource.score).toBe(600);
    expect(atGate.score).toBe(atSource.score);
    expect(atGate.coverage.explanation).toBe(atSource.coverage.explanation);
  });

  it('cdxgen, grype and the constant-1 scanners no longer suppress it either', () => {
    // One row each, same blind scan, so the closure is not read as syft-specific.
    // Each of these turned the hard FAIL into `excellent` before the allowlist.
    const formerSuppressors: Array<[string, Record<string, unknown>]> = [
      ['cdxgen',       { filesAnalyzed: 118 }],  // cdxgen.ts:206  — SBOM components
      ['grype',        { filesAnalyzed: 7 }],    // grype.ts:180   — vulnerable packages
      ['cargo-audit',  { filesAnalyzed: 1 }],    // cargo-audit:145 — literal 1
      ['schemathesis', { filesAnalyzed: 1 }],    // schemathesis:299 — literal 1
      ['aflpp',        { filesAnalyzed: 1 }],    // aflpp.ts:329   — literal 1
      ['phpstan',      { filesAnalyzed: 3 }],    // phpstan.ts:125 — files WITH errors
      ['selenium-gen', { filesAnalyzed: 9 }],    // selenium-gen:429 — files CA-005 named
    ];
    for (const [scanner, evidence] of formerSuppressors) {
      const r = scoreScan([...blindAnalyzers, result(scanner, evidence)], INVENTORY_633);
      expect(r.coverage.zeroCoverage, `${scanner} suppressed the hard FAIL`).toBe(true);
      expect(r.qualityLevel, `${scanner} suppressed the hard FAIL`).toBe('unknown');
    }
  });

  it('CONTROL — an allowlisted read-count DOES still lift the verdict', () => {
    // Non-vacuity for the whole block: the rule is not simply stuck on `true`. The
    // only difference from the arm above is that the added row is a real file reader.
    const r = scoreScan(
      [...blindAnalyzers, result('opengrep', { filesAnalyzed: 412, rulesEvaluated: 30 })],
      INVENTORY_633
    );
    expect(r.coverage.zeroCoverage).toBe(false);
    expect(r.qualityLevel).toBe('excellent');
    expect(r.score).toBe(1000);
  });
});

// ---------------------------------------------------------------------------
// C1-R2, CLOSED — an artifact count of 0 no longer MANUFACTURES a hard FAIL.
// ---------------------------------------------------------------------------

describe('C1-R2 CLOSED — an artifact count of 0 no longer votes for a FAIL', () => {
  /**
   * A source-only repository with no package manifests, scanned with the
   * `standard` profile, where opengrep's and gitleaks's `find` subshells threw and
   * their `|| undefined` guards correctly demoted them to NOT MEASURED
   * (opengrep.ts:122, gitleaks.ts:130). The only analyzers left reporting a number
   * are the supply-chain ones, and they truthfully report zero PACKAGES.
   */
  const guardedOut = [
    result('opengrep', { rulesEvaluated: 30 }),  // no filesAnalyzed: `|| undefined` fired
    result('gitleaks', { rulesEvaluated: 150 }), // ditto
  ];
  const emptySupplyChain = [
    result('syft',   { filesAnalyzed: 0, sbomPackages: [] }), // 0 packages
    result('trivy',  { filesAnalyzed: 0 }),                   // 0 Trivy Results
    result('cdxgen', { filesAnalyzed: 0 }),                   // 0 SBOM components
  ];

  it('the scan does NOT fail, and names none of the three as having read nothing', () => {
    const r = scoreScan([...guardedOut, ...emptySupplyChain], INVENTORY_633);
    expect(r.coverage.zeroCoverage).toBe(false);
    expect(r.qualityLevel).toBe('excellent');
    expect(r.score).toBe(1000);

    // The operator-facing sentence used to assert these three "read nothing",
    // rendering "0 packages" as "0 of 633 files". None of them is a file reader.
    for (const scanner of ['syft', 'trivy', 'cdxgen']) {
      expect(r.coverage.gaps.some(
        (g) => g.scanner === scanner && g.reason === 'zero_files_measured'
      ), `${scanner} is still named as an analyzer that read no files`).toBe(false);
    }
  });

  it('EQUIVALENCE — the gated scan is identical to the honestly-written one', () => {
    // The control this block already carried, now stated as an equality: demoting
    // at the gate must produce the same assessment as the three scanners omitting
    // the field themselves, which is how "not measured" is spelled (NFR-SB-C005).
    const honest = [
      result('syft',   { sbomPackages: [], scanScope: 'SBOM of 0 packages' }),
      result('trivy',  { scanScope: 'Scanned 0 target(s)' }),
      result('cdxgen', { scanScope: 'SBOM: 0 components' }),
    ];
    const atSource = scoreScan([...guardedOut, ...honest], INVENTORY_633);
    const atGate = scoreScan([...guardedOut, ...emptySupplyChain], INVENTORY_633);
    expect(atSource.coverage.zeroCoverage).toBe(false);
    expect(atSource.score).toBe(1000);
    expect(atGate.score).toBe(atSource.score);
    expect(atGate.coverage.explanation).toBe(atSource.coverage.explanation);
  });

  it('CONTROL — a real file reader measuring 0 is still a real hard FAIL', () => {
    // The rule must keep firing on what it is FOR. eslint-security.ts:131 has no
    // `|| undefined` guard, and its 0 genuinely means "I linted no files". This is
    // the arm that proves the allowlist narrowed the numerator without gutting it.
    const r = scoreScan(
      [...guardedOut, result('eslint-security', { filesAnalyzed: 0, rulesEvaluated: 10 })],
      INVENTORY_633
    );
    expect(r.coverage.zeroCoverage).toBe(true);
    expect(r.qualityLevel).toBe('unknown');
    expect(r.score).toBe(600);
    expect(SEMANTICS['eslint-security.ts'].kind).toBe('read-count');
  });
});

// ---------------------------------------------------------------------------
// 5. WHAT WAS ALREADY CONTAINED — the containments the allowlist did not replace.
// ---------------------------------------------------------------------------

describe('C1 — the containments that hold', () => {
  it('a SKIPPED scanner\'s count never reaches the numerator, whatever it means', () => {
    // spectral.ts:99 and threatmodel.ts:445 both emit a literal `filesAnalyzed: 0`
    // on a SKIPPED return. `applyFileInventoryCounts` strips it, so neither can
    // vote. This is why "0 because not applicable" is not already fleet-wide.
    const stripped = applyFileInventoryCounts(
      [
        result('spectral',    { filesAnalyzed: 0, rulesEvaluated: 0 }, { skipped: true, skipReason: 'no_api_spec' }),
        result('threatmodel', { filesAnalyzed: 0, rulesEvaluated: 0 }, { skipped: true }),
      ],
      INVENTORY_633
    );
    for (const r of stripped) {
      expect('filesAnalyzed' in (r.evidence ?? {})).toBe(false);
      expect(classifyCoverage(r)).toEqual({ coverageState: 'not_measured' });
    }
  });

  it('the `|| undefined` idiom is still in place on the scanners that rely on it', () => {
    // bandit/gosec/opengrep/gitleaks/grype/phpstan all emit a semantically wrong or
    // absent-worthy 0; the guard is the only reason none of them votes for a FAIL.
    // Deleting it is a silent behaviour change, so it is pinned here.
    for (const file of ['bandit.ts', 'gosec.ts', 'opengrep.ts', 'gitleaks.ts', 'grype.ts', 'phpstan.ts']) {
      const src = readFileSync(join(SCANNER_DIR, file), 'utf8');
      expect(
        /filesAnalyzed:\s*[^,\n]*\|\|\s*undefined/.test(src),
        `${file} lost its \`|| undefined\` guard — a 0 from it now votes for a REQ-SB-061 hard FAIL`
      ).toBe(true);
      expect(SEMANTICS[file].measuredZeroReachable).toBe(false);
    }
  });

  it('the `_file_inventory` row is the denominator only, never a numerator term', () => {
    // Otherwise the file walk itself would satisfy the rule for scanners that read
    // nothing, and REQ-SB-061 could never fire at all.
    const r = scoreScan([result('checkov', { filesAnalyzed: 0 })], INVENTORY_633);
    expect(r.coverage.zeroCoverage).toBe(true);
    expect(r.coverage.explanation).toContain('out of 633 file(s) present');
    expect(r.coverage.gaps.some((g) => g.scanner === '_file_inventory')).toBe(false);
  });
});
