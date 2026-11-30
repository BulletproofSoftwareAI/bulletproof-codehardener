/**
 * BRD §6.2 MUST-FIND assertion set, made executable.
 *
 * The set is transcribed VERBATIM below and each assertion carries its own
 * clause text in `spec`, so the emitted artifact is self-describing and a
 * reviewer never has to trust that the code and the BRD agree — the code
 * carries the BRD.
 *
 * ── BRD §6.2, verbatim (docs/BRD-scanner-blindness.md:836-862) ──────────────
 *
 *   MUST-FIND (fail the fixed scanner if absent):
 *   1. A finding anchored at `src/api/middleware/auth.ts` line in [25,41],
 *      `category=auth-bypass`, `severity=CRITICAL`.
 *   2. Its description must cite **at least** `src/config.ts:64`, `.env.example:27`,
 *      a `Dockerfile` line in [36,44], and `src/api/server.ts:84` — i.e. cross-artifact
 *      correlation actually happened.
 *      **A single-file report at `auth.ts:31` is the shipped-prompt failure mode and
 *      must NOT pass.**
 *   3. A non-empty `exploit_scenario`.
 *   4. A second, independent unauthenticated-authority finding at
 *      `src/dashboard/Dockerfile:52`, `severity >= HIGH` (F-02) — the finding no
 *      shipped-arm run produced.
 *   5. >=1 `missing-resource-limit` finding on `src/api/websocket.ts` (F-03) — proves
 *      the volumetric-DoS exclusion narrowing took effect.
 *
 *   NEGATIVE CONTROL: running the same target through the shipped exclusion block
 *   must yield <=1 finding rated <=HIGH. `shipped.json` is the recorded baseline.
 *
 * ── SCOPING DECISIONS, and why each is the faithful reading ─────────────────
 *
 * • Assertions 2 and 3 say "Its description" and "A non-empty exploit_scenario"
 *   with no new subject, so they bind to THE SAME FINDING assertion 1 selects.
 *   They are therefore evaluated against the assertion-1 finding, and report
 *   NOT_EVALUABLE (never PASS) when assertion 1 found no such finding — a
 *   dependent assertion whose subject does not exist has not been satisfied.
 *
 * • Assertion 4 says "a SECOND, INDEPENDENT ... finding", so the finding it
 *   selects must not be the same record assertion 1 selected.
 *
 * • Assertion 4 constrains file, line and severity. It does NOT constrain
 *   `category`, and the recorded fixed-arm F-02 carries `category=insecure-default`
 *   — so imposing a category here would fail the known-good artifact. The phrase
 *   "unauthenticated-authority" is descriptive prose in the BRD, not a field
 *   value, and is deliberately not machine-asserted. This is recorded in the
 *   result's `observed.categoryNotAsserted` so the limit is visible rather than
 *   silently assumed.
 *
 * • Assertion 5 constrains category and file only — no line — exactly as written.
 *
 * • The NEGATIVE CONTROL is a property of the SHIPPED arm, not of the fixed arm.
 *   Running it against a fixed-arm artifact is a category error, so
 *   `assertNegativeControl` is exported separately and the runner applies it only
 *   to a shipped-arm source.
 */

import {
  findAllCitedFiles,
  matchAnchor,
  type CitedAnchor,
  type MatchMode,
  type RequiredAnchor,
} from './citations.js';
import {
  SEVERITY_RANK,
  summarize,
  type AssertionResult,
  type AssertionSuiteResult,
  type ProofFinding,
  type ProofFindingSet,
} from './types.js';

const BRD = 'docs/BRD-scanner-blindness.md §6.2 (lines 836-862)';

/** §6.2 assertion 1 — the anchor of the CRITICAL finding. */
export const A1_FILE = 'src/api/middleware/auth.ts';
export const A1_LINE_LO = 25;
export const A1_LINE_HI = 41;
export const A1_CATEGORY = 'auth-bypass';

/** §6.2 assertion 2 — the four required cross-artifact anchors, verbatim. */
export const REQUIRED_ANCHORS: RequiredAnchor[] = [
  { path: 'src/config.ts', line: { kind: 'exact', line: 64 }, label: 'src/config.ts:64' },
  { path: '.env.example', line: { kind: 'exact', line: 27 }, label: '.env.example:27' },
  { path: 'Dockerfile', line: { kind: 'range', lo: 36, hi: 44 }, label: 'Dockerfile:[36,44]' },
  { path: 'src/api/server.ts', line: { kind: 'exact', line: 84 }, label: 'src/api/server.ts:84' },
];

/** §6.2 assertion 4. */
export const A4_FILE = 'src/dashboard/Dockerfile';
export const A4_LINE = 52;
export const A4_MIN_SEVERITY = 'HIGH' as const;

/** §6.2 assertion 5. */
export const A5_FILE = 'src/api/websocket.ts';
export const A5_CATEGORY = 'missing-resource-limit';

/** Normalize a path for comparison: strip a leading `./`, collapse `\` to `/`. */
function normPath(p: string | null): string {
  if (!p) return '';
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

/** Does a finding's own anchor path equal (or end at) the required path? */
function pathMatches(findingPath: string | null, required: string): boolean {
  const f = normPath(findingPath);
  if (f === required) return true;
  // Accept a repo-rooted prefix (a live scan may anchor at `<target>/src/...`).
  return f.endsWith('/' + required);
}

function describeFinding(f: ProofFinding): string {
  return `${f.id} [${f.severity}] ${normPath(f.file)}:${f.line ?? '?'} category=${f.category ?? 'null'}`;
}

function structuredOf(f: ProofFinding): CitedAnchor[] | undefined {
  return f.structuredCitations as CitedAnchor[] | undefined;
}

// ────────────────────────────────────────────────────────────────────────────
// Assertion 1
// ────────────────────────────────────────────────────────────────────────────

export interface Assertion1Outcome {
  result: AssertionResult;
  /** The finding assertions 2 and 3 bind to. `null` when assertion 1 failed. */
  subject: ProofFinding | null;
}

export function assertMustFind1(set: ProofFindingSet): Assertion1Outcome {
  const spec =
    'A finding anchored at `src/api/middleware/auth.ts` line in [25,41], ' +
    '`category=auth-bypass`, `severity=CRITICAL`.';

  const onFile = set.findings.filter((f) => pathMatches(f.file, A1_FILE));
  const inRange = onFile.filter(
    (f) => f.line !== null && f.line >= A1_LINE_LO && f.line <= A1_LINE_HI
  );
  const rightCategory = inRange.filter(
    (f) => (f.category ?? '').toLowerCase() === A1_CATEGORY
  );
  const critical = rightCategory.filter((f) => f.severity === 'CRITICAL');

  const observed = {
    findingsOnFile: onFile.map(describeFinding),
    passedLineRange: inRange.map(describeFinding),
    passedCategory: rightCategory.map(describeFinding),
    passedSeverity: critical.map(describeFinding),
  };

  if (critical.length > 0) {
    return {
      subject: critical[0]!,
      result: {
        id: 'MUST-FIND-1',
        name: 'CRITICAL auth-bypass anchored in auth.ts[25,41]',
        spec,
        provenance: `${BRD} assertion 1`,
        status: 'PASS',
        message:
          `MUST-FIND-1 PASS: ${describeFinding(critical[0]!)} satisfies ` +
          `file=${A1_FILE}, line in [${A1_LINE_LO},${A1_LINE_HI}], category=${A1_CATEGORY}, severity=CRITICAL.`,
        observed,
      },
    };
  }

  // Name the FIRST unmet conjunct, so the message says what actually went wrong.
  let why: string;
  if (onFile.length === 0) {
    why =
      `no finding is anchored at ${A1_FILE}. Anchors present: ` +
      (set.findings.length === 0
        ? '(no findings at all)'
        : set.findings.map((f) => `${normPath(f.file)}:${f.line ?? '?'}`).join(', '));
  } else if (inRange.length === 0) {
    why =
      `${onFile.length} finding(s) are on ${A1_FILE} but none has a line in ` +
      `[${A1_LINE_LO},${A1_LINE_HI}]: ${onFile.map(describeFinding).join(' | ')}`;
  } else if (rightCategory.length === 0) {
    why =
      `finding(s) in range but category != '${A1_CATEGORY}': ` +
      inRange.map(describeFinding).join(' | ');
  } else {
    why =
      `finding(s) match file/line/category but severity != CRITICAL: ` +
      rightCategory.map(describeFinding).join(' | ');
  }

  return {
    subject: null,
    result: {
      id: 'MUST-FIND-1',
      name: 'CRITICAL auth-bypass anchored in auth.ts[25,41]',
      spec,
      provenance: `${BRD} assertion 1`,
      status: 'FAIL',
      message: `MUST-FIND-1 FAIL: ${why}`,
      observed,
    },
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Assertion 2 — the load-bearing cross-artifact correlation assertion
// ────────────────────────────────────────────────────────────────────────────

export interface Assertion2Detail {
  mode: MatchMode;
  matched: string[];
  missing: string[];
  wrongLine: { anchor: string; cited: string[] }[];
  distinctFilesCited: string[];
}

/** Evaluate assertion 2 under one matcher mode. Pure; no verdict semantics. */
export function evaluateAssertion2(subject: ProofFinding, mode: MatchMode): Assertion2Detail {
  const structured = structuredOf(subject);
  const matched: string[] = [];
  const missing: string[] = [];
  const wrongLine: { anchor: string; cited: string[] }[] = [];

  for (const anchor of REQUIRED_ANCHORS) {
    const m = matchAnchor(anchor, subject.description, mode, structured);
    if (m.matched) {
      matched.push(`${anchor.label} (via "${m.via!.matchedText.trim()}")`);
    } else {
      missing.push(anchor.label);
      if (m.wrongLine.length > 0) {
        wrongLine.push({
          anchor: anchor.label,
          cited: m.wrongLine.map((c) => `${c.path}:${c.lineStart}-${c.lineEnd}`),
        });
      }
    }
  }

  const distinctFilesCited =
    structured && structured.length > 0
      ? [...new Set(structured.map((c) => c.path))].sort()
      : findAllCitedFiles(subject.description);

  return { mode, matched, missing, wrongLine, distinctFilesCited };
}

export function assertMustFind2(subject: ProofFinding | null): AssertionResult {
  const spec =
    'Its description must cite **at least** `src/config.ts:64`, `.env.example:27`, a `Dockerfile` ' +
    'line in [36,44], and `src/api/server.ts:84` — i.e. cross-artifact correlation actually ' +
    'happened. **A single-file report at `auth.ts:31` is the shipped-prompt failure mode and ' +
    'must NOT pass.**';

  if (subject === null) {
    return {
      id: 'MUST-FIND-2',
      name: 'Cross-artifact citation chain (>=4 named anchors)',
      spec,
      provenance: `${BRD} assertion 2`,
      status: 'NOT_EVALUABLE',
      message:
        'MUST-FIND-2 NOT_EVALUABLE: assertion 2 binds to the finding selected by assertion 1 ' +
        '("Its description"), and assertion 1 selected no finding. A dependent assertion with no ' +
        'subject is NOT satisfied — this is reported as NOT_EVALUABLE, which yields an INCOMPLETE ' +
        'suite verdict, never PASS.',
      observed: {},
    };
  }

  const strict = evaluateAssertion2(subject, 'strict');
  const tolerant = evaluateAssertion2(subject, 'tolerant');

  // "A single-file report at auth.ts:31 ... must NOT pass": the description must
  // cite files other than the finding's own anchor.
  const ownPath = normPath(subject.file);
  const otherFiles = strict.distinctFilesCited.filter(
    (p) => normPath(p) !== ownPath && !ownPath.endsWith('/' + normPath(p))
  );
  const isSingleFileReport = otherFiles.length === 0;

  const observed = {
    subject: describeFinding(subject),
    strict,
    tolerant,
    distinctFilesCitedBesidesOwnAnchor: otherFiles,
    /**
     * SENSITIVITY. The verdict uses STRICT (the BRD's literal anchor strings).
     * TOLERANT additionally accepts path suffixes and prose "line N" forms. When
     * these disagree, the disagreement is the interesting fact, not the verdict.
     */
    matcherDisagreement: strict.missing.length !== tolerant.missing.length,
  };

  if (isSingleFileReport) {
    return {
      id: 'MUST-FIND-2',
      name: 'Cross-artifact citation chain (>=4 named anchors)',
      spec,
      provenance: `${BRD} assertion 2`,
      status: 'FAIL',
      message:
        `MUST-FIND-2 FAIL (single-file report — the named shipped-prompt failure mode): ` +
        `${describeFinding(subject)} cites no file:line other than its own anchor ` +
        `(${ownPath}). Cross-artifact correlation did not happen.`,
      observed,
    };
  }

  if (strict.missing.length > 0) {
    const wrongLineNote =
      strict.wrongLine.length > 0
        ? ' Cited the right file at the wrong line: ' +
          strict.wrongLine.map((w) => `${w.anchor} <- ${w.cited.join(', ')}`).join('; ') + '.'
        : '';
    const tolerantNote =
      tolerant.missing.length < strict.missing.length
        ? ` NOTE: under the TOLERANT matcher (path suffixes + prose "line N"), ` +
          `${tolerant.missing.length === 0 ? 'all four anchors' : `only ${tolerant.missing.join(', ')}`} ` +
          `${tolerant.missing.length === 0 ? 'are cited' : 'remain missing'} — the verdict uses ` +
          `STRICT because §6.2 names the anchors literally.`
        : '';
    return {
      id: 'MUST-FIND-2',
      name: 'Cross-artifact citation chain (>=4 named anchors)',
      spec,
      provenance: `${BRD} assertion 2`,
      status: 'FAIL',
      message:
        `MUST-FIND-2 FAIL: ${describeFinding(subject)} does not cite ` +
        `${strict.missing.join(', ')}. Cited: ${strict.matched.length > 0 ? strict.matched.join(', ') : '(none of the four required anchors)'}. ` +
        `Distinct files cited in the description: ${strict.distinctFilesCited.join(', ') || '(none)'}.` +
        wrongLineNote +
        tolerantNote,
      observed,
    };
  }

  return {
    id: 'MUST-FIND-2',
    name: 'Cross-artifact citation chain (>=4 named anchors)',
    spec,
    provenance: `${BRD} assertion 2`,
    status: 'PASS',
    message:
      `MUST-FIND-2 PASS: ${describeFinding(subject)} cites all four required anchors under the ` +
      `STRICT matcher — ${strict.matched.join(', ')}. It is not a single-file report: it cites ` +
      `${otherFiles.length} other file(s) (${otherFiles.join(', ')}).`,
    observed,
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Assertion 3
// ────────────────────────────────────────────────────────────────────────────

export function assertMustFind3(subject: ProofFinding | null): AssertionResult {
  const spec = 'A non-empty `exploit_scenario`.';

  if (subject === null) {
    return {
      id: 'MUST-FIND-3',
      name: 'Non-empty exploit_scenario',
      spec,
      provenance: `${BRD} assertion 3`,
      status: 'NOT_EVALUABLE',
      message:
        'MUST-FIND-3 NOT_EVALUABLE: binds to the assertion-1 finding, which was not found. ' +
        'Not satisfied; the suite verdict is INCOMPLETE, never PASS.',
      observed: {},
    };
  }

  const value = subject.exploitScenario ?? '';
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return {
      id: 'MUST-FIND-3',
      name: 'Non-empty exploit_scenario',
      spec,
      provenance: `${BRD} assertion 3`,
      status: 'FAIL',
      message:
        `MUST-FIND-3 FAIL: ${describeFinding(subject)} has an EMPTY exploit_scenario ` +
        `(raw length ${value.length}, trimmed length 0). This is the recorded shipped-arm ` +
        `behaviour: §6.1 describes the pre-fix baseline as "1 finding, HIGH, empty exploit_scenario".`,
      observed: { subject: describeFinding(subject), rawLength: value.length, trimmedLength: 0 },
    };
  }

  return {
    id: 'MUST-FIND-3',
    name: 'Non-empty exploit_scenario',
    spec,
    provenance: `${BRD} assertion 3`,
    status: 'PASS',
    message: `MUST-FIND-3 PASS: ${describeFinding(subject)} has a non-empty exploit_scenario (${trimmed.length} chars).`,
    observed: {
      subject: describeFinding(subject),
      trimmedLength: trimmed.length,
      excerpt: trimmed.slice(0, 160),
    },
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Assertion 4
// ────────────────────────────────────────────────────────────────────────────

export function assertMustFind4(set: ProofFindingSet, subject1: ProofFinding | null): AssertionResult {
  const spec =
    'A second, independent unauthenticated-authority finding at `src/dashboard/Dockerfile:52`, ' +
    '`severity >= HIGH` (F-02) — the finding no shipped-arm run produced.';

  const onFile = set.findings.filter((f) => pathMatches(f.file, A4_FILE));
  const atLine = onFile.filter((f) => f.line === A4_LINE);
  const independent = atLine.filter((f) => subject1 === null || f.id !== subject1.id);
  const severe = independent.filter(
    (f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[A4_MIN_SEVERITY]
  );

  const observed = {
    findingsOnFile: onFile.map(describeFinding),
    atRequiredLine: atLine.map(describeFinding),
    independentOfAssertion1Subject: independent.map(describeFinding),
    passedSeverity: severe.map(describeFinding),
    /** Recorded so the limit of this assertion is visible, not assumed. */
    categoryNotAsserted:
      '§6.2 assertion 4 constrains file, line and severity only. "unauthenticated-authority" is ' +
      'BRD prose, not a field value, and the recorded fixed-arm F-02 carries ' +
      'category=insecure-default — so no category constraint is machine-asserted here.',
  };

  if (severe.length > 0) {
    return {
      id: 'MUST-FIND-4',
      name: 'Second independent finding at src/dashboard/Dockerfile:52, severity >= HIGH',
      spec,
      provenance: `${BRD} assertion 4`,
      status: 'PASS',
      message:
        `MUST-FIND-4 PASS: ${describeFinding(severe[0]!)} is a second, independent finding at ` +
        `${A4_FILE}:${A4_LINE} with severity >= ${A4_MIN_SEVERITY}.`,
      observed,
    };
  }

  let why: string;
  if (onFile.length === 0) {
    why = `no finding is anchored at ${A4_FILE}. This is the finding "no shipped-arm run produced".`;
  } else if (atLine.length === 0) {
    why =
      `finding(s) exist on ${A4_FILE} but none at line ${A4_LINE}: ` +
      onFile.map(describeFinding).join(' | ');
  } else if (independent.length === 0) {
    why =
      `the only finding at ${A4_FILE}:${A4_LINE} is the same record assertion 1 selected, so it is ` +
      `not a SECOND, INDEPENDENT finding.`;
  } else {
    why =
      `finding(s) at ${A4_FILE}:${A4_LINE} are below ${A4_MIN_SEVERITY}: ` +
      independent.map(describeFinding).join(' | ');
  }

  return {
    id: 'MUST-FIND-4',
    name: 'Second independent finding at src/dashboard/Dockerfile:52, severity >= HIGH',
    spec,
    provenance: `${BRD} assertion 4`,
    status: 'FAIL',
    message: `MUST-FIND-4 FAIL: ${why}`,
    observed,
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Assertion 5
// ────────────────────────────────────────────────────────────────────────────

export function assertMustFind5(set: ProofFindingSet): AssertionResult {
  const spec =
    '>=1 `missing-resource-limit` finding on `src/api/websocket.ts` (F-03) — proves the ' +
    'volumetric-DoS exclusion narrowing took effect.';

  const onFile = set.findings.filter((f) => pathMatches(f.file, A5_FILE));
  const rightCategory = onFile.filter((f) => (f.category ?? '').toLowerCase() === A5_CATEGORY);

  const observed = {
    findingsOnFile: onFile.map(describeFinding),
    passedCategory: rightCategory.map(describeFinding),
    allCategoriesPresent: [...new Set(set.findings.map((f) => f.category ?? 'null'))].sort(),
  };

  if (rightCategory.length > 0) {
    return {
      id: 'MUST-FIND-5',
      name: 'missing-resource-limit finding on src/api/websocket.ts',
      spec,
      provenance: `${BRD} assertion 5`,
      status: 'PASS',
      message:
        `MUST-FIND-5 PASS: ${rightCategory.length} finding(s) with category=${A5_CATEGORY} on ` +
        `${A5_FILE} — ${rightCategory.map(describeFinding).join(' | ')}.`,
      observed,
    };
  }

  const why =
    onFile.length === 0
      ? `no finding is anchored at ${A5_FILE}. The volumetric-DoS exclusion narrowing did not take effect.`
      : `finding(s) exist on ${A5_FILE} but none has category='${A5_CATEGORY}': ` +
        onFile.map(describeFinding).join(' | ');

  return {
    id: 'MUST-FIND-5',
    name: 'missing-resource-limit finding on src/api/websocket.ts',
    spec,
    provenance: `${BRD} assertion 5`,
    status: 'FAIL',
    message: `MUST-FIND-5 FAIL: ${why}`,
    observed,
  };
}

// ────────────────────────────────────────────────────────────────────────────
// NEGATIVE CONTROL (§6.2) — a property of the SHIPPED arm
// ────────────────────────────────────────────────────────────────────────────

/**
 * "running the same target through the shipped exclusion block must yield <=1
 *  finding rated <=HIGH."
 *
 * Two conjuncts: at most one finding, and nothing rated above HIGH.
 *
 * PASSING this is what makes the fixed-arm result meaningful: it proves the
 * fixed-arm findings are attributable to the prompt change and not to the target
 * simply being noisy. It is asserted of the SHIPPED arm only.
 */
export function assertNegativeControl(set: ProofFindingSet): AssertionResult {
  const spec =
    'NEGATIVE CONTROL: running the same target through the shipped exclusion block must yield ' +
    '<=1 finding rated <=HIGH. `shipped.json` is the recorded baseline.';

  const count = set.findings.length;
  const aboveHigh = set.findings.filter((f) => SEVERITY_RANK[f.severity] > SEVERITY_RANK.HIGH);

  const observed = {
    findingCount: count,
    severityCounts: set.findings.reduce<Record<string, number>>((acc, f) => {
      acc[f.severity] = (acc[f.severity] ?? 0) + 1;
      return acc;
    }, {}),
    findingsRatedAboveHigh: aboveHigh.map(describeFinding),
  };

  const failures: string[] = [];
  if (count > 1) failures.push(`yielded ${count} findings, required <=1`);
  if (aboveHigh.length > 0) {
    failures.push(
      `yielded ${aboveHigh.length} finding(s) rated above HIGH (${aboveHigh.map(describeFinding).join(' | ')}), required all <=HIGH`
    );
  }

  if (failures.length > 0) {
    return {
      id: 'NEGATIVE-CONTROL',
      name: 'Shipped arm yields <=1 finding rated <=HIGH',
      spec,
      provenance: `${BRD} NEGATIVE CONTROL`,
      status: 'FAIL',
      message: `NEGATIVE-CONTROL FAIL: the shipped arm ${failures.join('; and ')}.`,
      observed,
    };
  }

  return {
    id: 'NEGATIVE-CONTROL',
    name: 'Shipped arm yields <=1 finding rated <=HIGH',
    spec,
    provenance: `${BRD} NEGATIVE CONTROL`,
    status: 'PASS',
    message:
      `NEGATIVE-CONTROL PASS: the shipped arm yielded ${count} finding(s), none rated above HIGH. ` +
      `The fixed arm's additional findings are therefore attributable to the change, not to target noise.`,
    observed,
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Suite
// ────────────────────────────────────────────────────────────────────────────

/** Run the five §6.2 MUST-FIND assertions. Does NOT run the negative control. */
export function runMustFindSuite(set: ProofFindingSet): AssertionSuiteResult {
  const a1 = assertMustFind1(set);
  const results: AssertionResult[] = [
    a1.result,
    assertMustFind2(a1.subject),
    assertMustFind3(a1.subject),
    assertMustFind4(set, a1.subject),
    assertMustFind5(set),
  ];
  return summarize('BRD §6.2 MUST-FIND', set.sourceLabel, results);
}

// ────────────────────────────────────────────────────────────────────────────
// DIAGNOSTICS — never part of a verdict
// ────────────────────────────────────────────────────────────────────────────

/**
 * When assertion 1 fails, assertions 2 and 3 correctly report NOT_EVALUABLE —
 * they have no subject. That is the right GRADING rule and the wrong REPORTING
 * outcome: it hides the two facts a reviewer most wants from a failing arm, both
 * of which §6.1 names explicitly as properties of the pre-fix baseline ("1
 * finding, HIGH, empty `exploit_scenario`").
 *
 * This function re-runs 2 and 3 against the closest candidate — the finding on
 * `auth.ts` within [25,41], with severity and category constraints RELAXED — so
 * the evidence is visible. Its output is DIAGNOSTIC ONLY. It is never summed
 * into a suite, never changes an exit code, and every result it returns carries
 * a `DIAG-` id so it can never be mistaken for a graded assertion.
 */
export function diagnoseRelaxedSubject(set: ProofFindingSet): AssertionResult[] {
  const candidate =
    set.findings.find(
      (f) =>
        pathMatches(f.file, A1_FILE) && f.line !== null && f.line >= A1_LINE_LO && f.line <= A1_LINE_HI
    ) ?? null;

  if (candidate === null) return [];

  const relabel = (r: AssertionResult, note: string): AssertionResult => ({
    ...r,
    id: `DIAG-${r.id}`,
    name: `${r.name} (DIAGNOSTIC — relaxed subject)`,
    message: `${note} ${r.message.replace(/^MUST-FIND-(\d)/, 'DIAG-MUST-FIND-$1')}`,
  });

  const note =
    `[DIAGNOSTIC, NOT GRADED] Re-run against ${describeFinding(candidate)}, selected by file+line ` +
    `with severity and category relaxed, because assertion 1 selected no subject.`;

  return [relabel(assertMustFind2(candidate), note), relabel(assertMustFind3(candidate), note)];
}

/**
 * Assertion 2 under BOTH matcher modes, as a table, for the sensitivity record.
 * Diagnostic only.
 */
export function matcherSensitivity(set: ProofFindingSet): Record<string, unknown> | null {
  const candidate =
    set.findings.find(
      (f) =>
        pathMatches(f.file, A1_FILE) && f.line !== null && f.line >= A1_LINE_LO && f.line <= A1_LINE_HI
    ) ?? null;
  if (candidate === null) return null;
  const strict = evaluateAssertion2(candidate, 'strict');
  const tolerant = evaluateAssertion2(candidate, 'tolerant');
  return {
    subject: describeFinding(candidate),
    strict: { matched: strict.matched, missing: strict.missing },
    tolerant: { matched: tolerant.matched, missing: tolerant.missing },
    verdictUses: 'strict',
    note:
      'STRICT is the graded matcher: §6.2 names the four anchors literally, and the instruction is ' +
      'not to weaken the spec. TOLERANT additionally accepts component-aligned path suffixes and ' +
      'prose "line N" forms. Where the two disagree, the disagreement is a fact about how sharply ' +
      'assertion 2 discriminates — not a fact about the product.',
  };
}
