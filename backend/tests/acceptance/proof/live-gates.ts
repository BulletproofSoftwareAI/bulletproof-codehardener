/**
 * BRD §6.3 acceptance gates AC-001 and AC-002, made executable.
 *
 * These are the gates that CANNOT be evaluated from the recorded A/B artifacts,
 * because they are assertions about a SCAN RECORD (score, per-scanner coverage,
 * read log) and the A/B artifacts are bare finding lists produced by a
 * standalone script. Every function here therefore reports NOT_EVALUABLE — never
 * PASS — when handed a source that has no scan record.
 *
 * ── AC-002 IS THE REPLACED ONE. READ THIS BEFORE CHANGING IT. ───────────────
 *
 * The §6.3 table still prints the ORIGINAL AC-002:
 *
 *   "The proof scan's coverage record shows `filesScanned > 0` for `llm-vuln-scan`,
 *    and the deployment artifacts named in §3.4.1 appear in its read log."
 *
 * Appendix Z.2 (docs/BRD-scanner-blindness.md:1201-1220) REPLACES it, and says
 * why in one line: `filesScanned > 0` "passes on a completely unfixed build,
 * because the unfixed build reports 633." An acceptance criterion that the
 * defect satisfies is not an acceptance criterion. All five Z.2 clauses are
 * encoded below as AC-002.Z1 … AC-002.Z5.
 *
 * The read-log half of the old AC-002 is NOT discarded — it survives as its own
 * requirement, REQ-SB-051, whose acceptance criterion is "for each named artifact
 * class present in the §6 fixture, the analyzer's file-read log records a read".
 * It is encoded here as AC-002.RL and traced to REQ-SB-051 rather than to the
 * withdrawn AC-002 text.
 */

import { sanitizeScanPath } from '../../../src/services/scanners/scan-target-files.js';
import {
  summarize,
  type AssertionResult,
  type AssertionSuiteResult,
  type ProofFindingSet,
  type ProofScanRecord,
  type ProofScannerRow,
} from './types.js';

const BRD_63 = 'docs/BRD-scanner-blindness.md §6.3';
const BRD_Z2 = 'docs/BRD-scanner-blindness.md Appendix Z.2 (lines 1201-1220)';

export const LLM_VULN_SCAN = 'llm-vuln-scan';

/**
 * The deployment-artifact classes §3.4.1 names, and — for each — the concrete
 * paths that exist in the pinned fixture (`2d8b192`).
 *
 * A class with NO instance in the fixture is reported as `not-present` and does
 * not fail the gate: REQ-SB-051's criterion is scoped to "each named artifact
 * class PRESENT in the §6 fixture". A class WITH instances must be reached.
 */
export const DEPLOYMENT_ARTIFACT_CLASSES: { klass: string; paths: string[] }[] = [
  { klass: 'Dockerfile(s)', paths: ['Dockerfile', 'src/dashboard/Dockerfile'] },
  { klass: 'docker-compose*.yml', paths: [] },
  { klass: '.env / .env.example', paths: ['.env.example'] },
  { klass: 'config source files', paths: ['src/config.ts'] },
  { klass: 'entrypoint scripts', paths: [] },
  { klass: 'package.json scripts', paths: ['package.json', 'src/dashboard/package.json'] },
  { klass: 'k8s manifests', paths: [] },
];

function notEvaluable(id: string, name: string, spec: string, provenance: string, why: string): AssertionResult {
  return {
    id,
    name,
    spec,
    provenance,
    status: 'NOT_EVALUABLE',
    message: `${id} NOT_EVALUABLE: ${why}`,
    observed: {},
  };
}

function rowLabel(r: ProofScannerRow): string {
  const fa = r.evidence?.filesAnalyzed;
  return (
    `${r.scanner}(success=${r.success}, skipped=${r.skipped ?? false}` +
    `, skipReason=${r.skipReason ?? '-'}` +
    `, filesAnalyzed=${fa === undefined ? 'ABSENT' : fa === null ? 'null' : fa}` +
    `, coverageSource=${r.evidence?.coverageSource ?? 'ABSENT'})`
  );
}

/** Did the row DECLARE a numeric file count? Absent and null are both "no". */
function declaresCount(r: ProofScannerRow): boolean {
  const fa = r.evidence?.filesAnalyzed;
  return typeof fa === 'number';
}

// ────────────────────────────────────────────────────────────────────────────
// AC-001
// ────────────────────────────────────────────────────────────────────────────

/**
 * "The CRITICAL finding persists as `findings.severity = 'critical'` and the
 *  scan score is <=600 via the existing severity ceiling."
 *
 * Two conjuncts, and the first is a PERSISTENCE claim, not a production claim:
 * the point is that the finding survives triage, suppression and enrichment all
 * the way to the stored row. It is therefore asserted against the findings as
 * READ BACK from the product, which is what `set` must be.
 */
export function assertAc001(
  set: ProofFindingSet | null,
  scan: ProofScanRecord | null
): AssertionResult {
  const spec =
    "The CRITICAL finding persists as `findings.severity = 'critical'` and the scan score is " +
    '**≤600** via the existing severity ceiling.';
  const provenance = `${BRD_63} AC-001 (traces to REQ-SB-044; quality-score.ts:82-85,151-156)`;

  if (set === null || scan === null) {
    return notEvaluable(
      'AC-001',
      'CRITICAL persists and score <= 600',
      spec,
      provenance,
      'requires a live scan record (score + persisted findings). The recorded A/B artifacts carry ' +
        'no score, so this gate is not assertable from them and is NOT counted as satisfied.'
    );
  }

  const criticals = set.findings.filter((f) => f.severity === 'CRITICAL');
  const score = scan.score;

  const observed = {
    criticalCount: criticals.length,
    criticals: criticals.map((f) => `${f.id} ${f.file}:${f.line ?? '?'}`),
    score,
    qualityLevel: scan.qualityLevel ?? null,
    scanId: scan.scanId,
  };

  const failures: string[] = [];
  if (criticals.length === 0) {
    failures.push(
      "no persisted finding has severity 'critical' — the CRITICAL did not survive to the findings table"
    );
  }
  if (score === null) {
    failures.push(
      'the scan has NO score (null). A null score is "never scored" and is deliberately distinct ' +
        'from a low one; it does not satisfy "<=600", it means the ceiling was never exercised'
    );
  } else if (score > 600) {
    failures.push(
      `score is ${score}, required <=600. The severity ceiling did not apply, so a scan carrying a ` +
        'CRITICAL scored as though it did not'
    );
  }

  if (failures.length > 0) {
    return {
      id: 'AC-001',
      name: 'CRITICAL persists and score <= 600',
      spec,
      provenance,
      status: 'FAIL',
      message: `AC-001 FAIL: ${failures.join('; and ')}.`,
      observed,
    };
  }

  return {
    id: 'AC-001',
    name: 'CRITICAL persists and score <= 600',
    spec,
    provenance,
    status: 'PASS',
    message:
      `AC-001 PASS: ${criticals.length} persisted critical finding(s) ` +
      `(${observed.criticals.join(', ')}) and score ${score} <= 600.`,
    observed,
  };
}

// ────────────────────────────────────────────────────────────────────────────
// AC-002, Appendix Z.2 clauses 1-4  (clause 5 is the negative control, run
// separately against the pre-fix ref by the negative-control runner)
// ────────────────────────────────────────────────────────────────────────────

/** Z.2 clause 1 — a skipped row must not carry a file count. */
export function assertAc002Z1(scan: ProofScanRecord | null): AssertionResult {
  const spec =
    'For every scanner row with `skipped = true`, `evidence.filesAnalyzed` MUST be absent or ' +
    '`null` — never a number.';
  const provenance = `${BRD_Z2} clause 1`;
  if (scan === null) {
    return notEvaluable('AC-002.Z1', 'Skipped rows carry no file count', spec, provenance,
      'requires a live scan record.');
  }

  const skipped = scan.scannersExecuted.filter((r) => r.skipped === true);
  const offenders = skipped.filter(declaresCount);
  const observed = { skippedRowCount: skipped.length, offenders: offenders.map(rowLabel) };

  if (offenders.length > 0) {
    return {
      id: 'AC-002.Z1',
      name: 'Skipped rows carry no file count',
      spec,
      provenance,
      status: 'FAIL',
      message:
        `AC-002.Z1 FAIL: ${offenders.length} skipped row(s) report a numeric filesAnalyzed — ` +
        `${offenders.map(rowLabel).join(' | ')}. A skipped analyzer measured nothing; a number here ` +
        `is fabricated coverage (Appendix Z.1).`,
      observed,
    };
  }
  return {
    id: 'AC-002.Z1',
    name: 'Skipped rows carry no file count',
    spec,
    provenance,
    status: 'PASS',
    message: `AC-002.Z1 PASS: all ${skipped.length} skipped row(s) report filesAnalyzed as absent or null.`,
    observed,
  };
}

/** Z.2 clause 2 — no count is synthesized for a scanner that did not measure one. */
export function assertAc002Z2(scan: ProofScanRecord | null): AssertionResult {
  const spec =
    'For every scanner that does not itself report a measured file count, `filesAnalyzed` MUST be ' +
    'absent or `null` regardless of `skipped`.';
  const provenance = `${BRD_Z2} clause 2`;
  if (scan === null) {
    return notEvaluable('AC-002.Z2', 'No synthesized counts', spec, provenance, 'requires a live scan record.');
  }

  // `coverageSource === 'scanner'` is the ONE stamp of "the scanner measured
  // this itself" (types/index.ts:180-187). A count without that stamp is either
  // inferred or of unknown provenance, and Z.1 rules both out.
  const offenders = scan.scannersExecuted.filter(
    (r) => declaresCount(r) && r.evidence?.coverageSource !== 'scanner'
  );
  const measured = scan.scannersExecuted.filter(
    (r) => declaresCount(r) && r.evidence?.coverageSource === 'scanner'
  );
  const observed = {
    totalRows: scan.scannersExecuted.length,
    measuredRows: measured.map(rowLabel),
    offenders: offenders.map(rowLabel),
  };

  if (offenders.length > 0) {
    return {
      id: 'AC-002.Z2',
      name: 'No synthesized counts',
      spec,
      provenance,
      status: 'FAIL',
      message:
        `AC-002.Z2 FAIL: ${offenders.length} row(s) carry a numeric filesAnalyzed without ` +
        `coverageSource='scanner', i.e. a count nobody measured was inferred on their behalf — ` +
        `${offenders.map(rowLabel).join(' | ')}.`,
      observed,
    };
  }
  return {
    id: 'AC-002.Z2',
    name: 'No synthesized counts',
    spec,
    provenance,
    status: 'PASS',
    message:
      `AC-002.Z2 PASS: every numeric filesAnalyzed (${measured.length} row(s)) carries ` +
      `coverageSource='scanner'; no count was synthesized.`,
    observed,
  };
}

/**
 * Z.2 clause 3 — a serializing surface must distinguish ABSENT from ZERO.
 *
 * Asserted against the REST payload the dashboard actually consumes, because the
 * named non-compliant expression (`filesScanned: evidence.filesAnalyzed || 0`)
 * lived on that surface. `restRows` is the `scannerResults` array as served by
 * `GET /api/v1/scans/:id`.
 */
export function assertAc002Z3(restRows: unknown): AssertionResult {
  const spec =
    'Any surface serializing coverage MUST distinguish absent from zero. ' +
    '`filesScanned: evidence.filesAnalyzed || 0` coerces absent to `0` and is therefore non-compliant.';
  const provenance = `${BRD_Z2} clause 3`;

  if (!Array.isArray(restRows)) {
    return notEvaluable('AC-002.Z3', 'Absent != zero on the REST surface', spec, provenance,
      'requires the `scannerResults` array from GET /api/v1/scans/:id.');
  }

  const offenders: string[] = [];
  const notMeasured: string[] = [];
  for (const raw of restRows) {
    const r = raw as { scanner?: unknown; coverageState?: unknown; filesScanned?: unknown; evidence?: unknown };
    const state = String(r.coverageState ?? '');
    if (state !== 'measured') {
      notMeasured.push(String(r.scanner));
      const ev = (typeof r.evidence === 'object' && r.evidence !== null ? r.evidence : {}) as Record<string, unknown>;
      // The defect shape: a not-measured row serialized with a number (0 or
      // otherwise) rather than with the key absent.
      if (typeof r.filesScanned === 'number' || typeof ev['filesAnalyzed'] === 'number') {
        offenders.push(
          `${String(r.scanner)}(coverageState=${state}, filesScanned=${String(r.filesScanned)}, ` +
            `evidence.filesAnalyzed=${String(ev['filesAnalyzed'])})`
        );
      }
    }
  }

  const observed = { notMeasuredRows: notMeasured, offenders };
  if (offenders.length > 0) {
    return {
      id: 'AC-002.Z3',
      name: 'Absent != zero on the REST surface',
      spec,
      provenance,
      status: 'FAIL',
      message:
        `AC-002.Z3 FAIL: ${offenders.length} not-measured row(s) serialize a NUMBER where the key ` +
        `must be absent, collapsing "not measured" into "measured zero" — ${offenders.join(' | ')}.`,
      observed,
    };
  }
  return {
    id: 'AC-002.Z3',
    name: 'Absent != zero on the REST surface',
    spec,
    provenance,
    status: 'PASS',
    message:
      `AC-002.Z3 PASS: all ${notMeasured.length} not-measured row(s) omit the count entirely; ` +
      `absent is distinguishable from zero on the REST surface.`,
    observed,
  };
}

/**
 * Z.2 clause 4 — on the pinned fixture, `llm-vuln-scan` reports a count equal to
 * what it demonstrably read, and produces findings.
 *
 * "Demonstrably read" is the read log (REQ-SB-051). The invariant documented on
 * `ScanEvidence.filesReadLog` is that `filesAnalyzed` is the TRUE cardinality
 * and `filesReadLog.length < filesAnalyzed` means the LIST was truncated — so
 * equality is required in the untruncated case, and a recorded truncation is
 * accepted only when it is actually recorded (list shorter than the count),
 * never when the list is longer than the count, which no invariant permits.
 */
export function assertAc002Z4(
  scan: ProofScanRecord | null,
  llmFindings: ProofFindingSet | null
): AssertionResult {
  const spec =
    'On the pinned acceptance fixture, `llm-vuln-scan` MUST report a `filesAnalyzed` that equals ' +
    'the number of files the analyzer demonstrably read, and MUST produce `findings > 0`.';
  const provenance = `${BRD_Z2} clause 4`;

  if (scan === null || llmFindings === null) {
    return notEvaluable('AC-002.Z4', 'llm-vuln-scan count == read log, and findings > 0', spec, provenance,
      'requires a live scan record on the pinned fixture.');
  }

  const row = scan.scannersExecuted.find((r) => r.scanner === LLM_VULN_SCAN);
  if (!row) {
    return {
      id: 'AC-002.Z4',
      name: 'llm-vuln-scan count == read log, and findings > 0',
      spec,
      provenance,
      status: 'FAIL',
      message:
        `AC-002.Z4 FAIL: no '${LLM_VULN_SCAN}' row exists in scanners_executed at all. Scanners present: ` +
        scan.scannersExecuted.map((r) => r.scanner).join(', '),
      observed: { scannersPresent: scan.scannersExecuted.map((r) => r.scanner) },
    };
  }

  /**
   * INC-N — THE FAIL-CLOSED SHAPE IS NOT EVALUABLE HERE.
   *
   * Checked FIRST, before any of the clauses below, because `pipeline.ts` strips
   * `filesAnalyzed`, `coverageSource` AND `filesReadLog` from any row with
   * `skipped === true` — so a correctly fail-closed row carries none of the three
   * and would fire THREE of this gate's failures at once. The harness would then
   * report FAIL on the behaviour the operator ruled for.
   *
   * NOT_EVALUABLE, and deliberately neither of the alternatives:
   *   - not PASS, because nothing was demonstrated. The analyzer declined to
   *     review, so there is no count and no read log to agree with each other, and
   *     "no evidence of the defect" is not evidence of the fix.
   *   - not FAIL, because nothing is broken. Refusing to emit findings it did not
   *     read is the analyzer working as ruled.
   *
   * The gate becomes evaluable again the moment the analyzer runs on a transport
   * that can actually read — which is the scoped increment this ruling defers to.
   */
  if (row.skipped === true && row.skipReason === 'llm_no_files_read') {
    return notEvaluable('AC-002.Z4', 'llm-vuln-scan count == read log, and findings > 0', spec, provenance,
      'the analyzer declined to review under the INC-N fail-closed rule (skipReason=llm_no_files_read): ' +
        'its agents read no files, so every candidate finding was discarded as unsourced. There is ' +
        'therefore no count and no read log to check against each other, and this gate has nothing to ' +
        'measure. NOT a pass — nothing was demonstrated; NOT a fail — nothing is broken. Re-run on a ' +
        'transport that can read source (configure an LLM API key) to make this gate evaluable.');
  }

  /**
   * INC-N ROUND 2 — the ALL-FABRICATED shape is not evaluable here EITHER, and
   * for exactly the reason above.
   *
   * `llm_all_paths_fabricated` also rides `skipped: true`, so `pipeline.ts`
   * strips `filesAnalyzed`, `coverageSource` and `filesReadLog` from the
   * persisted row and this gate would fire three failure clauses at once on an
   * analyzer that behaved correctly. Adding the terminal state without adding
   * this branch would have shipped a harness that FAILS the fix.
   *
   * Kept as a SEPARATE branch rather than folded into a set membership test: the
   * two states have different messages because they send the operator to
   * different checks, and a shared "declined to review" line would erase the one
   * fact that distinguishes them.
   */
  if (row.skipped === true && row.skipReason === 'llm_all_paths_fabricated') {
    return notEvaluable('AC-002.Z4', 'llm-vuln-scan count == read log, and findings > 0', spec, provenance,
      'the analyzer discarded its entire result set under the INC-N path-existence rule ' +
        '(skipReason=llm_all_paths_fabricated): every finding it produced was anchored at a file the ' +
        'scan target does not contain, so none of them could be reported. The row is consequently ' +
        'stripped of its count and read log, and this gate has nothing to measure. NOT a pass — ' +
        'nothing was demonstrated; NOT a fail — the analyzer correctly refused to report findings it ' +
        'could not have sourced. Investigate why the review cited files that do not exist (on the ' +
        'host-bridge transport it is given no file-reading tools) to make this gate evaluable.');
  }

  const fa = row.evidence?.filesAnalyzed;
  const log = row.evidence?.filesReadLog ?? null;
  const distinctRead = log === null ? null : new Set(log).size;
  const findingCount = llmFindings.findings.length;

  const observed = {
    row: rowLabel(row),
    filesAnalyzed: fa ?? null,
    readLogLength: log === null ? null : log.length,
    readLogDistinct: distinctRead,
    findingCount,
    truncationRecorded: typeof fa === 'number' && distinctRead !== null && distinctRead < fa,
  };

  const failures: string[] = [];
  if (typeof fa !== 'number') {
    failures.push(
      `filesAnalyzed is ${fa === undefined ? 'ABSENT' : 'null'} — on the pinned fixture the analyzer ` +
        'must MEASURE and report a count, not decline to'
    );
  }
  if (log === null) {
    failures.push(
      'filesReadLog is absent, so "the number of files the analyzer demonstrably read" cannot be ' +
        'established and the count cannot be checked against anything (REQ-SB-051). NOTE: the read ' +
        'log is deliberately not served over REST — it must be read from scans.scanners_executed'
    );
  } else if (typeof fa === 'number') {
    if (distinctRead! > fa) {
      failures.push(
        `the read log holds ${distinctRead} distinct paths but filesAnalyzed is ${fa}. No invariant ` +
          'permits a log longer than its own cardinality; the two disagree'
      );
    } else if (distinctRead! < fa) {
      const scope = row.evidence?.scanScope ?? '';
      if (!/truncat/i.test(String(scope))) {
        failures.push(
          `the read log holds ${distinctRead} distinct paths against filesAnalyzed=${fa}. That is the ` +
            'documented TRUNCATION shape, but the cut is not named in scanScope, so it is a silent ' +
            `truncation. scanScope was: ${JSON.stringify(scope)}`
        );
      }
    }
  }
  /**
   * INC-N — THE CONFABULATION CLAUSE, and the hole that let proof run 1 through.
   *
   * That run recorded `readLogLength: 0` with `findingCount: 34`, and satisfied
   * every clause this gate had: the row was not skipped, it declared a numeric
   * count, and it produced findings. But findings emitted against an EMPTY read
   * log are not a measurement of anything — the analyzer cannot have sourced them,
   * and on inspection it had not: the cited paths did not exist in the fixture and
   * it cited both a `.js` and a `.ts` form of the same module, which no reader can
   * see.
   *
   * `log === null` is included alongside `distinctRead === 0`: an ABSENT log is
   * the live pre-fix row shape, and without it the gate could be satisfied by
   * omitting the log rather than by reading anything.
   *
   * This clause is reached only on a NON-skipped row — the fail-closed shape
   * returns above — so it can never fire on the analyzer correctly refusing.
   */
  if (findingCount > 0 && (log === null || distinctRead === 0)) {
    failures.push(
      `llm-vuln-scan reported ${findingCount} finding(s) while its read log is ` +
        `${log === null ? 'ABSENT' : 'EMPTY'} — findings emitted with no sourced reads, the ` +
        'CONFABULATION shape. An analyzer that opened no file cannot have found anything in one; ' +
        'the recorded proof runs at this shape cited paths that do not exist in the fixture. This ' +
        'is worse than the zero-finding blindness the gate was written for: it is a false POSITIVE ' +
        'carrying invented evidence'
    );
  }
  if (findingCount === 0) {
    failures.push(
      'llm-vuln-scan produced 0 findings on the pinned fixture. Appendix Z.1 records that zero ' +
        'findings have EVER been produced by this analyzer, so 0 here is the unfixed behaviour'
    );
  }

  if (failures.length > 0) {
    return {
      id: 'AC-002.Z4',
      name: 'llm-vuln-scan count == read log, and findings > 0',
      spec,
      provenance,
      status: 'FAIL',
      message: `AC-002.Z4 FAIL: ${failures.join('; and ')}.`,
      observed,
    };
  }

  return {
    id: 'AC-002.Z4',
    name: 'llm-vuln-scan count == read log, and findings > 0',
    spec,
    provenance,
    status: 'PASS',
    message:
      `AC-002.Z4 PASS: llm-vuln-scan reports filesAnalyzed=${fa} against ${distinctRead} distinct ` +
      `read-log path(s)${observed.truncationRecorded ? ' (truncation recorded in scanScope)' : ''}, ` +
      `and produced ${findingCount} finding(s).`,
    observed,
  };
}

/**
 * AC-002.RL — REQ-SB-051 read-log reachability.
 *
 * The surviving half of the withdrawn AC-002: "the deployment artifacts named in
 * §3.4.1 appear in its read log". Scoped, per REQ-SB-051's own criterion, to the
 * artifact classes actually PRESENT in the pinned fixture.
 *
 * Read-log entries are SANITIZED forms (`sanitizeScanPath`, injective but NOT
 * idempotent), so a probe is matched by sanitizing the probe — never by
 * unsanitizing an entry, which would corrupt every backslash.
 */
export function assertAc002ReadLog(scan: ProofScanRecord | null): AssertionResult {
  const spec =
    'Every deployment artifact the directive names MUST be reachable by the analyzer regardless of ' +
    'focus-area shard. For each named artifact class present in the §6 fixture, the analyzer\'s ' +
    'file-read log records a read. A shard that cannot reach a deployment artifact is a test failure.';
  const provenance = `${BRD_63} AC-002 (read-log half) / REQ-SB-051 / §3.4.1`;

  if (scan === null) {
    return notEvaluable('AC-002.RL', '§3.4.1 deployment artifacts appear in the read log', spec, provenance,
      'requires a live scan record; the read log lives in scans.scanners_executed and is never served over REST.');
  }

  const row = scan.scannersExecuted.find((r) => r.scanner === LLM_VULN_SCAN);
  const log = row?.evidence?.filesReadLog ?? null;
  if (!row || log === null) {
    return {
      id: 'AC-002.RL',
      name: '§3.4.1 deployment artifacts appear in the read log',
      spec,
      provenance,
      status: 'FAIL',
      message:
        `AC-002.RL FAIL: ${!row ? `no '${LLM_VULN_SCAN}' row exists` : 'the row carries no filesReadLog'}, ` +
        'so per-artifact reachability is unassertable. REQ-SB-051 exists precisely because a COUNT ' +
        'cannot answer "was the Dockerfile reached".',
      observed: { rowPresent: Boolean(row), readLogPresent: false },
    };
  }

  const logSet = new Set(log);
  const perClass: { klass: string; status: string; reached: string[]; missing: string[] }[] = [];
  const failures: string[] = [];

  for (const { klass, paths } of DEPLOYMENT_ARTIFACT_CLASSES) {
    if (paths.length === 0) {
      perClass.push({ klass, status: 'not-present-in-fixture', reached: [], missing: [] });
      continue;
    }
    const reached: string[] = [];
    const missing: string[] = [];
    for (const p of paths) {
      // Sanitize the PROBE, never unsanitize the entry.
      if (logSet.has(sanitizeScanPath(p))) reached.push(p);
      else missing.push(p);
    }
    // A class is satisfied when at least one of its instances was read; the
    // requirement is that the CLASS is reachable, and §3.4.1 enumerates classes.
    if (reached.length === 0) {
      failures.push(`${klass} (none of ${paths.join(', ')} appear in the read log)`);
      perClass.push({ klass, status: 'NOT REACHED', reached, missing });
    } else {
      perClass.push({ klass, status: 'reached', reached, missing });
    }
  }

  const observed = {
    readLogSize: log.length,
    readLogSample: log.slice(0, 40),
    perClass,
  };

  if (failures.length > 0) {
    return {
      id: 'AC-002.RL',
      name: '§3.4.1 deployment artifacts appear in the read log',
      spec,
      provenance,
      status: 'FAIL',
      message:
        `AC-002.RL FAIL: ${failures.length} §3.4.1 artifact class(es) present in the fixture were ` +
        `NOT reached by llm-vuln-scan — ${failures.join('; ')}. Read log holds ${log.length} path(s).`,
      observed,
    };
  }

  const assertedClasses = perClass.filter((c) => c.status === 'reached');
  return {
    id: 'AC-002.RL',
    name: '§3.4.1 deployment artifacts appear in the read log',
    spec,
    provenance,
    status: 'PASS',
    message:
      `AC-002.RL PASS: all ${assertedClasses.length} §3.4.1 artifact class(es) present in the pinned ` +
      `fixture appear in llm-vuln-scan's read log (${log.length} path(s) total): ` +
      assertedClasses.map((c) => `${c.klass} -> ${c.reached.join(', ')}`).join('; ') + '.',
    observed,
  };
}

/** Run every live gate. `restRows` is `scannerResults` from GET /api/v1/scans/:id. */
export function runLiveGates(
  set: ProofFindingSet | null,
  scan: ProofScanRecord | null,
  restRows: unknown
): AssertionSuiteResult {
  return summarize('BRD §6.3 live gates (AC-001, AC-002 per Appendix Z.2)', scan?.scanId ?? '(no live scan)', [
    assertAc001(set, scan),
    assertAc002Z1(scan),
    assertAc002Z2(scan),
    assertAc002Z3(restRows),
    assertAc002Z4(scan, set),
    assertAc002ReadLog(scan),
  ]);
}
