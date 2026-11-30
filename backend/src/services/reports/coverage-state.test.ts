/**
 * INC1-04 / REQ-SB-067 — the coverage classifier truth table (C10-C17) and the
 * dashboard static census (C18a/b/c, C19a/b/c).
 *
 * Specified in TODO/INC1-06-tests-and-negative-control.md §4.2, as amended by
 * remediation round 2 (C-7 i/ii/iii and C-9).
 *
 * The census exists because `tsc --strict` cannot see four of the nine dashboard
 * render sites: `(r.evidence?.filesAnalyzed ?? 0) > 0` and
 * `r.evidence?.filesAnalyzed || r.filesScanned || 0` both compile clean once
 * `filesScanned` becomes optional. Without C18/C19 the minimum diff that turns
 * `tsc` green leaves four sites still hiding or fabricating coverage.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

import {
  classifyCoverage,
  COVERAGE_NOT_MEASURED_LABEL,
  MAX_PLAUSIBLE_FILES_SCANNED,
  type CoverageClassification,
} from './coverage-state.js';

// ─── C10-C17: the classifier truth table ──────────────────────────────────────

describe('INC1-04 / REQ-SB-067 — classifyCoverage truth table', () => {
  it('C10: a marked, successful, non-skipped count is measured', () => {
    expect(classifyCoverage({ success: true, evidence: { filesAnalyzed: 42, coverageSource: 'scanner' } })).toEqual({
      coverageState: 'measured',
      filesScanned: 42,
    });
  });

  it('C11: a measured ZERO is measured — distinct from absent', () => {
    // This is the fact the old `|| 0` coercion destroyed. After INC-1,
    // `filesScanned: 0` genuinely means "we measured, and it was zero".
    expect(classifyCoverage({ success: true, evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } })).toEqual({
      coverageState: 'measured',
      filesScanned: 0,
    });
  });

  it('C12: a LEGACY row with a count but no provenance marker is NOT measured', () => {
    // The damaging case: 254 stored scans carry counts that may have been inferred.
    // For those rows we genuinely cannot tell, so the honest answer is "not measured".
    const r = classifyCoverage({ success: true, evidence: { filesAnalyzed: 633 } });
    expect(r).toEqual({ coverageState: 'not_measured' });
    expect('filesScanned' in r).toBe(false);
  });

  it('C13: skipped: true with a marked count is NOT measured (Z.2 clause 1)', () => {
    expect(
      classifyCoverage({
        success: true,
        skipped: true,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' },
      }),
    ).toEqual({ coverageState: 'not_measured' });
  });

  it('C14: success: false with a marked count is NOT measured', () => {
    expect(
      classifyCoverage({ success: false, evidence: { filesAnalyzed: 42, coverageSource: 'scanner' } }),
    ).toEqual({ coverageState: 'not_measured' });
  });

  it('C15: null / undefined evidence is NOT measured', () => {
    expect(classifyCoverage({ success: true, evidence: null })).toEqual({ coverageState: 'not_measured' });
    expect(classifyCoverage({ success: true, evidence: undefined })).toEqual({ coverageState: 'not_measured' });
    expect(classifyCoverage({ success: true })).toEqual({ coverageState: 'not_measured' });
  });

  it('C16: non-finite, negative and non-number counts are NOT measured', () => {
    const cases: unknown[] = [NaN, Infinity, -Infinity, -1, '633', null, undefined, {}, []];
    for (const filesAnalyzed of cases) {
      const r = classifyCoverage({
        success: true,
        evidence: { filesAnalyzed: filesAnalyzed as number, coverageSource: 'scanner' },
      });
      expect(r, `filesAnalyzed=${JSON.stringify(filesAnalyzed)}`).toEqual({ coverageState: 'not_measured' });
    }
  });

  it('C17: for every not_measured result, absence is STRUCTURAL, not undefined-valued', () => {
    // `filesScanned: undefined` is a PRESENT key in JS and an ABSENT key after
    // JSON.stringify. Only the latter is what a client sees, so the classifier must
    // omit the key rather than set it to undefined.
    const notMeasured: CoverageClassification[] = [
      classifyCoverage({ success: true, skipped: true, evidence: { filesAnalyzed: 1, coverageSource: 'scanner' } }),
      classifyCoverage({ success: false, evidence: { filesAnalyzed: 1, coverageSource: 'scanner' } }),
      classifyCoverage({ success: true, evidence: { filesAnalyzed: 633 } }),
      classifyCoverage({ success: true, evidence: null }),
    ];
    for (const r of notMeasured) {
      expect(r.coverageState).toBe('not_measured');
      expect('filesScanned' in r).toBe(false);
      expect(Object.keys(r)).toEqual(['coverageState']);
      expect(JSON.stringify(r)).toBe('{"coverageState":"not_measured"}');
    }
  });

  it('the not-measured label is defined in exactly one place', () => {
    expect(COVERAGE_NOT_MEASURED_LABEL).toBe('not measured');
  });

  // ── Numeric plausibility (docs/analysis/inc1-code-review.md §1a, MEDIUM) ─────
  //
  // REPRODUCED BEFORE THE FIX: `classifyCoverage({success:true, evidence:{filesAnalyzed:
  // 3.7, coverageSource:'scanner'}})` returned `{coverageState:'measured',
  // filesScanned:3.7}`, and `Number.MAX_SAFE_INTEGER` did the same. The predicate was
  // `Number.isFinite(n) && n >= 0`, which admits both. `coverageSource: 'scanner'`
  // means "this number can be trusted as a genuine measurement", and that claim cannot
  // be made for a value that is not even shaped like a file count.

  it('C16b: a NON-INTEGER count is NOT measured — files are countable, 3.7 is not a count', () => {
    for (const filesAnalyzed of [3.7, 0.5, -0.5, 1e-7, 632.9999]) {
      const r = classifyCoverage({
        success: true,
        evidence: { filesAnalyzed, coverageSource: 'scanner' },
      });
      expect(r, `filesAnalyzed=${filesAnalyzed}`).toEqual({ coverageState: 'not_measured' });
      expect('filesScanned' in r).toBe(false);
    }
  });

  it('C16c: an IMPLAUSIBLY LARGE count is NOT measured — MAX_SAFE_INTEGER is not a repository', () => {
    for (const filesAnalyzed of [
      Number.MAX_SAFE_INTEGER,
      9007199254740991,
      MAX_PLAUSIBLE_FILES_SCANNED + 1,
      1_000_000,
    ]) {
      const r = classifyCoverage({
        success: true,
        evidence: { filesAnalyzed, coverageSource: 'scanner' },
      });
      expect(r, `filesAnalyzed=${filesAnalyzed}`).toEqual({ coverageState: 'not_measured' });
    }
  });

  it('C16d: the ceiling itself and every plausible count below it ARE measured', () => {
    // The bound must reject the implausible without rejecting real repositories.
    for (const filesAnalyzed of [0, 1, 17, 633, 49_999, MAX_PLAUSIBLE_FILES_SCANNED]) {
      expect(
        classifyCoverage({ success: true, evidence: { filesAnalyzed, coverageSource: 'scanner' } }),
        `filesAnalyzed=${filesAnalyzed}`,
      ).toEqual({ coverageState: 'measured', filesScanned: filesAnalyzed });
    }
  });

  it('C16e: an implausible value is REJECTED, never rounded or clamped into plausibility', () => {
    // Clamping 3.7 → 4, or MAX_SAFE_INTEGER → totalFiles, would INVENT a measurement.
    // That is the same defect class as the inference REQ-SB-067 deleted, so the only
    // acceptable outcome is `not_measured` with the key structurally absent.
    for (const filesAnalyzed of [3.7, Number.MAX_SAFE_INTEGER]) {
      const r = classifyCoverage({
        success: true,
        evidence: { filesAnalyzed, coverageSource: 'scanner' },
      });
      expect(JSON.stringify(r)).toBe('{"coverageState":"not_measured"}');
    }
  });
});

// ─── C18 / C19: the dashboard static census ───────────────────────────────────
//
// EXPECTED COUNTS ARE NAMED CONSTANTS WITH A COMMENT, per INC1-06 §4.2's explicit
// instruction: "a census whose expected value nobody can re-derive is a census
// nobody will maintain." Every number below was re-derived by a fresh grep over
// dashboard/src on 2026-07-29, after the INC1-04 edits landed. The commands are in
// each comment so the next implementer can reproduce them.

/**
 * C18a. `grep -rn "filesAnalyzed" dashboard/src --include="*.ts" --include="*.tsx" | wc -l`
 * Post-fix: 2. Both are type declarations; every read, render and aggregate is gone.
 * Pre-fix baseline for contrast: 11 lines, of which 9 were non-declaration
 * (scan-detail-page 1371/1374/1594/1595/1644, generate-scan-pdf 537/766/1086/1195).
 */
const EXPECTED_FILES_ANALYZED_LINES = 2;

/**
 * C18b. `grep -rn "filesScanned" dashboard/src --include="*.ts" --include="*.tsx" | wc -l`
 * Post-fix: 31. Every one is a type declaration, a `scan.filesScanned`
 * (ScannedFile[] — files WITH FINDINGS, a different quantity), a comment, or a read
 * guarded by `coverageState` within its enclosing statement.
 */
const EXPECTED_FILES_SCANNED_LINES = 31;

/** C19c statement window — see the C-7(ii) remediation note in INC1-06 §4.2. */
const GUARD_WINDOW_LINES = 3;

const REPO_ROOT = path.resolve(__dirname, '../../../..');
const DASHBOARD_SRC = path.join(REPO_ROOT, 'dashboard', 'src');
const PAGE_TSX = path.join(DASHBOARD_SRC, 'app', 'scans', '[id]', 'page.tsx');
const PDF_TS = path.join(DASHBOARD_SRC, 'lib', 'generate-scan-pdf.ts');

/** Every .ts/.tsx file under dashboard/src, recursively. */
function dashboardSources(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const p = path.join(dir, entry);
    if (statSync(p).isDirectory()) out.push(...dashboardSources(p));
    else if (/\.tsx?$/.test(entry)) out.push(p);
  }
  return out;
}

interface Hit {
  file: string;
  line: number;
  text: string;
}

function collect(token: string): { hits: Hit[]; byFile: Map<string, string[]> } {
  const hits: Hit[] = [];
  const byFile = new Map<string, string[]>();
  for (const file of dashboardSources(DASHBOARD_SRC).sort()) {
    const lines = readFileSync(file, 'utf8').split('\n');
    byFile.set(file, lines);
    lines.forEach((text, i) => {
      if (text.includes(token)) hits.push({ file: path.relative(REPO_ROOT, file), line: i + 1, text });
    });
  }
  return { hits, byFile };
}

const show = (hits: Hit[]) => hits.map((h) => `${h.file}:${h.line}: ${h.text.trim()}`).join('\n');

// SKIP LOUDLY only if the whole dashboard package is absent — never for a missing
// individual file, which is a failure, not an environment difference.
const dashboardPresent = existsSync(DASHBOARD_SRC);
if (!dashboardPresent) {
  // eslint-disable-next-line no-console
  console.warn(
    '\n' +
      '='.repeat(78) +
      '\nINC-1 C18/C19 DASHBOARD CENSUS SKIPPED\n' +
      `Reason: ${DASHBOARD_SRC} does not exist in this checkout.\n` +
      'REQ-SB-067 coverage rendering is therefore UNVERIFIED on the dashboard surface.\n' +
      '='.repeat(78) +
      '\n',
  );
}

describe.skipIf(!dashboardPresent)('INC1-04 / REQ-SB-067 — dashboard derives nothing (C18)', () => {
  it('C18a: `filesAnalyzed` survives exactly twice, both as type declarations', () => {
    const { hits } = collect('filesAnalyzed');
    // case-sensitive `includes` already excludes `totalFilesAnalyzed`? No — it does
    // not, so filter it explicitly: `totalFilesAnalyzed` contains a capital F.
    const exact = hits.filter((h) => /(?<![A-Za-z])filesAnalyzed/.test(h.text));
    const DECL = /^\s*filesAnalyzed\?: number;\s*$/;
    const offenders = exact.filter((h) => !DECL.test(h.text));
    expect(offenders, `non-declaration reads of filesAnalyzed remain:\n${show(offenders)}`).toEqual([]);
    expect(exact, `expected ${EXPECTED_FILES_ANALYZED_LINES} lines:\n${show(exact)}`).toHaveLength(
      EXPECTED_FILES_ANALYZED_LINES,
    );
  });

  it('C18b: every `filesScanned` line is a declaration, the ScannedFile[] field, a comment, or coverageState-guarded', () => {
    const { hits, byFile } = collect('filesScanned');
    const DECL = /^\s*filesScanned\?: (number|ScannedFile\[\]);\s*$/;
    const SCAN_FIELD = /\bscan\.filesScanned\b/;
    const COMMENT = /^\s*(\/\/|\*|\/\*)/;
    const GUARD = /coverageState|\bmeasured\b|\bmeasuredScanners\b/;

    const offenders = hits.filter((h) => {
      if (DECL.test(h.text) || SCAN_FIELD.test(h.text) || COMMENT.test(h.text)) return false;
      if (GUARD.test(h.text)) return false;
      // Statement window: the guard may sit on a preceding line of the same
      // multi-line statement (C-9 / C-7(ii) remediation).
      const lines = byFile.get(path.join(REPO_ROOT, h.file))!;
      const prev = lines
        .slice(Math.max(0, h.line - 1 - 12), h.line - 1)
        .filter((l) => l.trim())
        .slice(-GUARD_WINDOW_LINES);
      return !prev.some((l) => GUARD.test(l));
    });

    expect(offenders, `unguarded coverage reads of filesScanned:\n${show(offenders)}`).toEqual([]);
    expect(hits, `expected ${EXPECTED_FILES_SCANNED_LINES} lines:\n${show(hits)}`).toHaveLength(
      EXPECTED_FILES_SCANNED_LINES,
    );
  });

  it('C18b-integrity: every `measured` / `measuredScanners` binding derives from coverageState', () => {
    // Without this, the C18b guard token could be gamed by naming any unrelated
    // local `measured`.
    for (const file of [PAGE_TSX, PDF_TS]) {
      const src = readFileSync(file, 'utf8');
      const bindings = [...src.matchAll(/const (?:measured|measuredScanners)\b[\s\S]{0,220}?;/g)];
      expect(bindings.length, `no measured binding found in ${path.basename(file)}`).toBeGreaterThan(0);
      for (const b of bindings) {
        expect(b[0], `binding in ${path.basename(file)} does not derive from coverageState:\n${b[0]}`).toContain(
          'coverageState',
        );
      }
    }
  });

  it('C18c: no forbidden fabrication literal survives anywhere in dashboard/src', () => {
    const FORBIDDEN = [
      'result.filesScanned > 0',
      '(result.evidence.filesAnalyzed ?? 0) > 0',
      '(result.evidence?.filesAnalyzed ?? 0) > 0',
      'result.evidence!.filesAnalyzed',
      'ev.filesAnalyzed',
      'r.evidence?.filesAnalyzed',
      '|| r.filesScanned',
      '|| result.filesScanned',
      'totalFromInventory || totalFromScanners',
    ];
    const offenders: string[] = [];
    for (const file of dashboardSources(DASHBOARD_SRC)) {
      const lines = readFileSync(file, 'utf8').split('\n');
      lines.forEach((text, i) => {
        for (const bad of FORBIDDEN) {
          if (text.includes(bad)) {
            offenders.push(`${path.relative(REPO_ROOT, file)}:${i + 1}: [${bad}] ${text.trim()}`);
          }
        }
        // A coverage gap must never be rendered as `-` or `N/A`.
        if ((text.includes(": '-'") || text.includes("'N/A'")) && /filesScanned|coverageState/.test(text)) {
          offenders.push(`${path.relative(REPO_ROOT, file)}:${i + 1}: [gap-as-'-'/'N/A'] ${text.trim()}`);
        }
      });
    }
    expect(offenders, `forbidden coverage-fabrication literals:\n${offenders.join('\n')}`).toEqual([]);
  });
});

describe.skipIf(!dashboardPresent)('INC1-04 §9.4 — each of the four unguarded sites is individually proven (C19)', () => {
  it('C19a: page.tsx — rows 2/3/4 and sites A and B', () => {
    const src = readFileSync(PAGE_TSX, 'utf8');
    expect(src).toContain("coverageState?: 'measured' | 'not_measured';"); // row 2
    expect(src).toContain('function coverageLabel('); // §9.1 formatter
    expect(src).toContain("result.coverageState === 'measured'"); // row 4 tile
    expect(src).toContain("r.coverageState === 'measured'"); // site B aggregate
    expect(src).toContain('not measured');
    // Rows 3 AND site A. Exactly twice: fixing only one leaves this red.
    const COVERAGE_LABEL_CALLS = 2; // row 3 (:1258 pre-fix) and site A (:1594 pre-fix)
    expect(src.split('{coverageLabel(result)}').length - 1).toBe(COVERAGE_LABEL_CALLS);
    // Site B: the aggregate is nullable and the headline can say "not measured".
    expect(src).toContain('const totalFilesAnalyzed: number | null');
    expect(src).toContain('totalFilesAnalyzed === null');
  });

  it('C19b: generate-scan-pdf.ts — row 7 and sites C and D, with per-consumer substrings', () => {
    const src = readFileSync(PDF_TS, 'utf8');
    const count = (s: string) => src.split(s).length - 1;

    expect(src).toContain("coverageState?: 'measured' | 'not_measured';"); // row 7
    const SITE_C_AND_D_AGGREGATES = 2; // site C (:537 pre-fix) and site D (:1086 pre-fix)
    expect(count("r.coverageState === 'measured'")).toBe(SITE_C_AND_D_AGGREGATES);
    const PER_RESULT_READS = 3; // rows 9, 10, 12
    expect(count("result.coverageState === 'measured'")).toBeGreaterThanOrEqual(PER_RESULT_READS);
    // C-7(i): three, not four. Site C's consumer + site D's two consumers.
    const NULL_GUARDS = 3;
    expect(count('totalFilesAnalyzed === null')).toBeGreaterThanOrEqual(NULL_GUARDS);
    expect(src).toContain('not measured');
    expect(src).toContain('not meas.');

    // Per-consumer required substrings — what actually pins behaviour. Each of the
    // three is individually necessary, so no two can pass while the third is skipped.
    expect(src).toContain("['Files Analyzed', totalFilesAnalyzed === null"); // site C's consumer
    expect(src).toContain("'Codebase Coverage (not measured)'"); // site D's sectionTitle
    expect(src).toContain('This scan reports NO measured file coverage'); // site D's coverageText
  });

  it('C19c: no unguarded interpolation of the aggregate (statement-scoped)', () => {
    const lines = readFileSync(PDF_TS, 'utf8').split('\n');
    const interps = lines.filter((l) => l.includes('${totalFilesAnalyzed}')).length;
    const guards = lines.filter((l) => l.includes('totalFilesAnalyzed === null')).length;
    // Directional, NOT equality: site C's consumer uses String(totalFilesAnalyzed)
    // rather than an interpolation, so guards legitimately exceed interpolations.
    expect(interps).toBeLessThanOrEqual(guards);

    const unguarded: string[] = [];
    lines.forEach((text, i) => {
      if (!text.includes('${totalFilesAnalyzed}')) return;
      const prev = lines
        .slice(Math.max(0, i - 12), i)
        .filter((l) => l.trim())
        .slice(-GUARD_WINDOW_LINES);
      const guarded =
        text.includes('totalFilesAnalyzed === null') ||
        prev.some((l) => l.includes('totalFilesAnalyzed === null'));
      if (!guarded) unguarded.push(`generate-scan-pdf.ts:${i + 1}: ${text.trim()}`);
    });
    expect(
      unguarded,
      `\`\${totalFilesAnalyzed}\` interpolated with no null guard in the enclosing statement:\n${unguarded.join('\n')}`,
    ).toEqual([]);
    expect(interps).toBeGreaterThan(0); // non-vacuous
  });
});
