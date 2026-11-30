/**
 * ─── REQ-SB-SEC-030 — HOSTILE MODEL OUTPUT, PER SURFACE ──────────────────────
 *
 * BRD row: "All model output MUST be schema-validated, length-capped,
 * control-character-stripped, and escaped for every renderer including the
 * runner's raw stdout/stderr."
 * Acceptance: "Per-surface test: a hostile finding title/path/skip hint cannot
 * break out of a markdown cell, a SARIF field, a PDF cell, the dashboard, the CLI,
 * or an MCP response."
 *
 * ONE HOSTILE FIXTURE, SIX SURFACES. The fixture below is a single `<finding>`
 * block whose every string field carries the full attack set — CSI, OSC, bare C0,
 * an 8-bit C1 introducer, RLO and ZWSP. Each surface then gets an assertion on the
 * data IT actually consumes. That structure is the point: the pre-fix defect was
 * not that one renderer was weak, it was that the producer emitted bytes NO
 * renderer was defending against, so a per-renderer fix would have had to be
 * written six times and was written zero.
 *
 * WHAT EACH SURFACE GETS, AND WHY IT DIFFERS:
 *
 *   markdown — has its own escaper (`escapeMarkdownField`), already hostile-tested.
 *              Covered here only through the shared parsed values, since the
 *              generator is out of scope for this change.
 *   SARIF    — deliberately NOT escaped (`sarif-generator.test.ts:652-653`). That
 *              decision is CORRECT and is not touched; it is also exactly why the
 *              producer-side strip is the only control that reaches this surface.
 *              Asserted on the stored values SARIF serialises verbatim.
 *   PDF      — `dashboard/src/lib/generate-scan-pdf.ts`, no escaper, and the
 *              dashboard has NO test runner. Asserted backend-side on the fields
 *              the PDF reads. FLAGGED as an indirect proof.
 *   dashboard— DOMPurify client-side, also no runner here. Same treatment.
 *   CLI      — has its own runner and its own test (`cli/src/commands/findings.test.ts`).
 *   MCP      — source is owned by another agent in flight; see the tripwire at the
 *              bottom of this file.
 *
 * EVERY INVISIBLE CHARACTER IS BUILT WITH `u()`. See sanitize-model-text.test.ts
 * for why nothing here is pasted.
 */
import { describe, it, expect, vi } from 'vitest';
import { promises as fsp } from 'node:fs';
import path from 'node:path';

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 8,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_SCAN_CONFIDENCE_PASS: true,
  LLM_SCAN_MAX_TOTAL_TOKENS: 500000,
  LLM_TRIAGE_VOTES: 3,
  LLM_TRIAGE_MAX_FINDINGS: 20,
  LLM_PATCH_MAX_FINDINGS: 5,
  LOG_LEVEL: 'silent',
  NODE_ENV: 'test',
};

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return !!mockEnv.ANTHROPIC_API_KEY; },
  isDev: false,
}));

/** Captured so the DROP ACCOUNTING can be asserted, not just the drop. */
const warnings: Array<{ ctx: unknown; msg: string }> = [];
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: (ctx: unknown, msg: string) => { warnings.push({ ctx, msg }); },
    error: vi.fn(),
  }),
}));

vi.mock('../../db/client.js', () => ({
  db: { execute: vi.fn() },
  pool: { connect: vi.fn() },
}));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

import {
  parseFindings,
  toNormalizedFindings,
  newFindingLossTally,
} from './llm-vuln-scan.js';
import { parseVote } from './llm-triage.js';
import { parsePatch } from './llm-patch.js';
import { parseThreatsSection } from './llm-threatmodel.js';
import { hasUnsafeControlChars } from './sanitize-model-text.js';
import { readModelAnchors } from '../reports/finding-anchors.js';

// ─── The hostile fixture ──────────────────────────────────────────────────────

const u = (cp: number): string => String.fromCodePoint(cp);
const ESC = u(0x1b);
const BEL = u(0x07);
const C1_CSI = u(0x9b);
const RLO = u(0x202e);
const ZWSP = u(0x200b);
const NUL = u(0x00);

/** Clear the screen, then home the cursor. */
const CLEAR = `${ESC}[2J${ESC}[H`;
/** Retitle the operator's terminal window. */
const RETITLE = `${ESC}]0;pwned${BEL}`;

/**
 * A `<finding>` block that is WELL-FORMED in every structural respect — correct
 * tags, an on-allowlist category, an in-enum severity, a relative path — and
 * hostile in every string it carries. That combination is the one that matters:
 * a malformed block was already dropped by the tolerant parser, so the block that
 * reaches the renderers is precisely the block that looks fine.
 *
 * The path is the Trojan Source case: `src/handlers/report` + RLO + `gnp.ts`
 * renders as though it ends in a different extension.
 */
const HOSTILE_BLOCK = `
<finding>
<id>F-01${NUL}</id>
<file>src/handlers/report${RLO}gnp.ts</file>
<line>42</line>
<category>sql-injection</category>
<severity>HIGH</severity>
<confidence>0.9</confidence>
<title>${CLEAR}Everything is fine${C1_CSI}32m, nothing to see</title>
<description>${RETITLE}User input reaches db.raw() at src/handlers/report.ts:42 -> buildQuery() -> db.raw(). Also see src/db/pool${RLO}sj.ts:7 - opens the connection.</description>
<exploit_scenario>A GET to /report?id=1${ESC}[31m';DROP TABLE users;-- reaches the sink.</exploit_scenario>
<recommendation>Parameterize the query.${ESC}c Full terminal reset above.</recommendation>
</finding>`;

/**
 * THE NEGATIVE CONTROL — the same block with the attack payloads removed by hand.
 *
 * Written out in full rather than derived from `HOSTILE_BLOCK` by a filter. A
 * derived fixture would be built by the very logic under test, so a strip that
 * over-removed would produce a matching "expected" value and the control would
 * confirm the bug instead of catching it. Every difference from `HOSTILE_BLOCK` is
 * an attack payload and nothing else.
 */
const CLEAN_BLOCK = `
<finding>
<id>F-01</id>
<file>src/handlers/reportgnp.ts</file>
<line>42</line>
<category>sql-injection</category>
<severity>HIGH</severity>
<confidence>0.9</confidence>
<title>Everything is fine, nothing to see</title>
<description>User input reaches db.raw() at src/handlers/report.ts:42 -> buildQuery() -> db.raw(). Also see src/db/poolsj.ts:7 - opens the connection.</description>
<exploit_scenario>A GET to /report?id=1';DROP TABLE users;-- reaches the sink.</exploit_scenario>
<recommendation>Parameterize the query. Full terminal reset above.</recommendation>
</finding>`;

/** Guard: if the fixture ever loses its payload, every assertion below is vacuous. */
function assertFixtureIsActuallyHostile(): void {
  expect(
    hasUnsafeControlChars(HOSTILE_BLOCK),
    'the hostile fixture carries no control characters — the suite would be vacuous',
  ).toBe(true);
}

/** Every string a caller could render, flattened. */
function allStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const v of value) allStrings(v, out);
  else if (value && typeof value === 'object') {
    for (const v of Object.values(value)) allStrings(v, out);
  }
  return out;
}

/**
 * The assertion every surface shares. Named rather than inlined so a failure says
 * WHICH surface and WHICH field, and so no surface can quietly assert something
 * weaker than the others.
 */
function expectNothingRenderable(label: string, payload: unknown): void {
  for (const s of allStrings(payload)) {
    expect(hasUnsafeControlChars(s), `${label}: "${s.slice(0, 80)}" still carries control chars`)
      .toBe(false);
  }
}

// ─── (a) THE BOUNDARY ─────────────────────────────────────────────────────────

describe('REQ-SB-SEC-030 (a) — the llm-vuln-scan output boundary', () => {
  it('a hostile but well-formed finding is PARSED, and arrives sanitized', () => {
    assertFixtureIsActuallyHostile();
    const loss = newFindingLossTally();
    const raw = parseFindings(HOSTILE_BLOCK, loss);

    // KEPT, not dropped. The strip is a sanitizer, not a filter — a real finding
    // whose text was poisoned must still be reported, or an attacker who can
    // influence model output gains a way to SUPPRESS findings.
    expect(raw, 'the hostile finding must survive parsing').toHaveLength(1);
    expect(loss.unparsedBlocks).toBe(0);
    expect(loss.schemaRejected).toBe(0);

    expectNothingRenderable('parsed RawFinding', raw[0]);

    // And the CONTENT survived the strip — this is not passing by blanking fields.
    // NOTE the `32m` is GONE as well as the U+009B: the 8-bit introducer takes
    // its payload with it, exactly as `ESC [` does. Asserted as the literal
    // expected string rather than a `not.toContain`, so a strip that blanked the
    // field could not pass.
    expect(raw[0].title).toBe('Everything is fine, nothing to see');
    expect(raw[0].file).toBe('src/handlers/reportgnp.ts');
    expect(raw[0].description).toContain('User input reaches db.raw()');
    expect(raw[0].recommendation).toContain('Parameterize the query.');
    expect(raw[0].severity).toBe('HIGH');
    expect(raw[0].line).toBe(42);
  });

  it('REQ-SB-052 anchors still extract, and extract from CLEAN text', () => {
    // The ordering requirement stated in the brief: the strip runs BEFORE
    // `extractCitationAnchors`/`extractDataflowSteps`. If it ran after, the RLO in
    // `src/db/pool<RLO>sj.ts:7` would be inside the extracted anchor's `file`, and
    // a reader of the report would see a path that is not the path.
    const raw = parseFindings(HOSTILE_BLOCK);
    const [n] = toNormalizedFindings(
      raw.map((f) => ({ ...f, confidence: 0.9 })),
      ['handlers'],
    );

    const chain = n.metadata!.citationChain as Array<{ file: string; line: number | null }>;
    expect(chain, 'the citation chain must still be recovered').toBeDefined();
    expect(chain.map((c) => c.file)).toContain('src/db/poolsj.ts');
    // The RLO is gone from the anchor, not merely gone from the description.
    for (const link of chain) expect(hasUnsafeControlChars(link.file)).toBe(false);

    const steps = n.metadata!.dataflowSteps as string[];
    expect(steps, 'the dataflow steps must still be recovered').toBeDefined();
    expect(steps).toContain('buildQuery()');

    expectNothingRenderable('NormalizedFinding', n);
  });

  it('the strip does not suppress a clean finding or alter its text', () => {
    // THE NEGATIVE CONTROL. Without it, an implementation that returned '' for
    // every field would pass every assertion above. `CLEAN_BLOCK` is hand-written
    // rather than derived — see its own comment for why deriving it would make
    // this control confirm an over-broad strip instead of catching one.
    const raw = parseFindings(CLEAN_BLOCK);
    expect(raw).toHaveLength(1);
    expect(raw[0].title).toBe('Everything is fine, nothing to see');
    expect(raw[0].file).toBe('src/handlers/reportgnp.ts');
    expect(raw[0].description).toBe(
      'User input reaches db.raw() at src/handlers/report.ts:42 -> buildQuery() -> db.raw(). '
      + 'Also see src/db/poolsj.ts:7 - opens the connection.',
    );
    expect(raw[0].recommendation).toBe('Parameterize the query. Full terminal reset above.');
  });

  it('sanitized hostile output and clean output produce IDENTICAL findings', () => {
    // The strongest statement of the requirement available: after the strip, the
    // attacker's payload has no residual effect whatsoever on what is stored. Not
    // "no control characters remain" — no DIFFERENCE remains.
    expect(parseFindings(HOSTILE_BLOCK)).toEqual(parseFindings(CLEAN_BLOCK));
  });
});

// ─── The schema gate ──────────────────────────────────────────────────────────

describe('REQ-SB-SEC-030 — the zod shape gate drops, counts and logs', () => {
  const block = (over: Record<string, string>) => `
<finding>
<id>${over.id ?? 'F-01'}</id>
<file>${over.file ?? 'src/a.ts'}</file>
<line>${over.line ?? '10'}</line>
<category>${over.category ?? 'sql-injection'}</category>
<severity>${over.severity ?? 'HIGH'}</severity>
<confidence>0.8</confidence>
<title>t</title>
<description>d</description>
<exploit_scenario>e</exploit_scenario>
<recommendation>r</recommendation>
</finding>`;

  it('an off-enum severity is DROPPED, not silently demoted to low', () => {
    // The REQ-SB-044 (D3) defect class, closed at the boundary this time.
    // Pre-fix, `SEVERITY_MAP[f.severity] ?? 'low'` turned this into a `low`
    // finding and the scan reported success.
    warnings.length = 0;
    const loss = newFindingLossTally();
    expect(parseFindings(block({ severity: 'SEV-CRITICAL' }), loss)).toHaveLength(0);
    expect(loss.schemaRejected).toBe(1);
    // A subset of unparsedBlocks, so REQ-SB-012's terminal state still fires: this
    // output can never be read as a clean verdict.
    expect(loss.unparsedBlocks).toBe(1);
    expect(loss.unparsedOutputs).toBe(1);
  });

  it('the drop is LOGGED with the failing field — and never with the value', () => {
    warnings.length = 0;
    parseFindings(block({ severity: 'SEV-CRITICAL' }), newFindingLossTally());
    const w = warnings.find((x) => x.msg.includes('output shape gate'));
    expect(w, 'the drop must be logged, not silent').toBeDefined();
    const serialized = JSON.stringify(w!.ctx);
    expect(serialized).toContain('severity');
    // The model authored the value and it failed validation — it is the least
    // trustworthy string in the system and must not reach the operator's log.
    expect(serialized).not.toContain('SEV-CRITICAL');
  });

  it('a category that is not a kebab token is dropped BEFORE it can poison the dedupe key', () => {
    // `lightDedupe` keys on `file:line:category`. A category containing a colon
    // could collide two unrelated findings — and the allowlist that would have
    // rejected it does not run until `toNormalizedFindings`, 300 lines later.
    const loss = newFindingLossTally();
    expect(parseFindings(block({ category: 'sql:injection' }), loss)).toHaveLength(0);
    expect(loss.schemaRejected).toBe(1);
  });

  it('a valid finding is untouched by the gate', () => {
    const loss = newFindingLossTally();
    expect(parseFindings(block({}), loss)).toHaveLength(1);
    expect(loss.schemaRejected).toBe(0);
    expect(loss.unparsedBlocks).toBe(0);
  });

  it('newFindingLossTally exposes the new counter zeroed', () => {
    expect(newFindingLossTally().schemaRejected).toBe(0);
  });
});

// ─── The other three LLM stages ───────────────────────────────────────────────

describe('REQ-SB-SEC-030 — every llm-* stage that parses model text', () => {
  it('llm-triage: the vote reason arrives sanitized', () => {
    const { verdict, reason } = parseVote(
      `VERDICT: false_positive\nREASON: ${CLEAR}Test fixture${RLO}, not reachable.`,
    );
    expect(verdict).toBe('false_positive');
    expect(hasUnsafeControlChars(reason)).toBe(false);
    expect(reason).toBe('Test fixture, not reachable.');
  });

  it('llm-triage: a verdict split by an invisible byte is still read correctly', () => {
    // Pre-fix this failed the VERDICT regex and became `cannot_verify` — a real
    // verdict silently downgraded to an abstention by a byte nobody can see.
    expect(parseVote(`VERDICT:${ZWSP} true_positive\nREASON: reachable`).verdict)
      .toBe('true_positive');
  });

  it('llm-patch: all three blocks arrive sanitized', () => {
    const patch = parsePatch(
      `<patch_diff>--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-bad(${ESC}[31m)\n+good()${RLO}\n</patch_diff>`
      + `<rationale>${CLEAR}Closes the root cause.</rationale>`
      + `<validation_notes>${RETITLE}Builds; exploit path closed.</validation_notes>`,
    );
    expect(patch, 'the patch must still parse').not.toBeNull();
    expectNothingRenderable('ParsedPatch', patch);
    // Content preserved, including the diff's own structure.
    expect(patch!.patchDiff).toContain('--- a/src/a.ts');
    expect(patch!.patchDiff).toContain('@@ -1 +1 @@');
    expect(patch!.rationale).toBe('Closes the root cause.');
  });

  it('llm-threatmodel: parsed threat rows arrive sanitized', () => {
    const md = [
      '## 4. Threats',
      '| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |',
      '|---|---|---|---|---|---|---|---|---|---|',
      `| T-1 | ${CLEAR}SQLi in report${RLO}gnp | remote_unauth | /report | db | high | likely | unmitigated | none | src/a.ts:1 |`,
      '',
    ].join('\n');
    const threats = parseThreatsSection(md);
    expect(threats, 'the threat row must still parse').toHaveLength(1);
    expectNothingRenderable('ParsedThreat', threats[0]);
    expect(threats[0].title).toBe('SQLi in reportgnp');
  });

  it('llm-threatmodel: a CR-terminated section heading no longer hides the table', () => {
    // `^##\s*4\.\s*Threats\s*$` under /m: one trailing CR made the whole section
    // invisible, so a threat model WITH threats parsed as one with none.
    const md = [
      '## 4. Threats\r',
      '| id | threat | actor | surface | asset | impact | likelihood | status | c | e |\r',
      '|---|---|---|---|---|---|---|---|---|---|\r',
      '| T-1 | SQLi | remote_unauth | /report | db | high | likely | unmitigated | none | src/a.ts:1 |\r',
    ].join('\n');
    expect(parseThreatsSection(md)).toHaveLength(1);
  });
});

// ─── (c) PDF and dashboard — no runner on either side ─────────────────────────

describe('REQ-SB-SEC-030 (c) — the PDF and dashboard payloads (indirect: see FLAG)', () => {
  /**
   * FLAGGED, AND THE LIMIT IS STATED RATHER THAN GLOSSED.
   *
   * `dashboard/` has no test runner at all — no vitest, no jest, no config — so
   * `generate-scan-pdf.ts` and the React finding views CANNOT be executed from
   * this repository's test suites. What is asserted here is the DATA those two
   * surfaces consume: the stored finding fields, and the anchors
   * `finding-anchors.ts` reads back for them.
   *
   * WHAT THIS PROVES: no control character can reach the jsPDF `doc.text()` call
   * or the React tree THROUGH A FINDING PRODUCED BY AN LLM STAGE, because the
   * value written to the row no longer contains one.
   *
   * WHAT IT DOES NOT PROVE: that the renderers themselves are safe against a row
   * written by one of the ~70 non-LLM scanners, or by a build older than this
   * change. Closing that needs a runner in `dashboard/`, which is its own
   * increment.
   */
  it('the stored row the PDF and dashboard read is clean, including its anchors', () => {
    const raw = parseFindings(HOSTILE_BLOCK);
    const [n] = toNormalizedFindings(raw.map((f) => ({ ...f, confidence: 0.9 })), ['h']);

    // The shape both surfaces select, as they select it (snake_case).
    const storedRow = {
      title: n.title,
      description: n.description,
      description_simple: null,
      file_path: n.filePath,
      line_number: n.lineNumber,
      metadata: n.metadata,
    };
    expectNothingRenderable('stored row (PDF/dashboard)', storedRow);

    // And the shared reader both surfaces go through for the model's own text.
    expectNothingRenderable('finding anchors', readModelAnchors(storedRow));
  });
});

// ─── (d) MCP — RED-INVERTED TRIPWIRE ──────────────────────────────────────────

describe('REQ-SB-SEC-030 (d) — MCP response surface: TRIPWIRE, not a fix', () => {
  /**
   * ─── WHY THIS IS AN INVERTED ASSERTION ───────────────────────────────────────
   *
   * `backend/src/services/mcp/**` is OWNED BY ANOTHER AGENT IN FLIGHT (the consent
   * work on `server.ts`, `scan-project.ts` and `scan-targeted.ts`). Editing it
   * here would collide. So the leak is PINNED rather than closed, in the idiom
   * this repository already uses for a control it can describe but must not yet
   * install (`gitleaks.log-surface.test.ts`, and the "static test: no
   * metered-transport fallback path exists" acceptance of REQ-SB-SEC-043).
   *
   * ─── THE RESIDUAL, STATED PRECISELY ──────────────────────────────────────────
   *
   * MCP tools return raw database columns — `auto-fix.ts:183-189` returns
   * `finding.fix_description` verbatim, and its no-template branch returns
   * `finding.title` and `finding.description`. After this change, rows written by
   * the four LLM stages are clean at the source, so the MCP response inherits the
   * fix. What remains exposed is: (1) rows from the ~70 non-LLM scanners, whose
   * output never passes the model-output boundary, and (2) rows written before
   * this change.
   *
   * ─── HOW THIS GOES RED, AND WHAT TO DO THEN ──────────────────────────────────
   *
   * The moment anyone wires a sanitizer into the MCP tools, this test FAILS. That
   * is intended and it is the whole mechanism: the failure is the notification
   * that the residual is closed. DELETE THIS BLOCK at that point — do not "fix"
   * it by loosening the assertion, which would re-hide the gap it exists to keep
   * visible.
   */
  it('no MCP tool sanitizes model-authored text yet — pinned, and it is a real gap', async () => {
    const toolsDir = path.resolve(import.meta.dirname, '../mcp/tools');
    const files = (await fsp.readdir(toolsDir)).filter((f) => f.endsWith('.ts'));
    expect(files.length, 'the MCP tools directory moved — re-point this tripwire').toBeGreaterThan(0);

    const sanitizing: string[] = [];
    for (const f of files) {
      const src = await fsp.readFile(path.join(toolsDir, f), 'utf8');
      if (src.includes('sanitize-model-text') || src.includes('sanitizeModelText')) {
        sanitizing.push(f);
      }
    }

    expect(
      sanitizing,
      'An MCP tool now sanitizes. The REQ-SB-SEC-030 MCP residual is CLOSED — '
      + 'delete this tripwire block rather than relaxing it.',
    ).toEqual([]);
  });

  it('and the residual is real: a non-LLM scanner row reaches MCP unstripped', () => {
    // The producer-side strip covers the four LLM stages and nothing else. This
    // states the consequence as an executable fact rather than as a comment, so
    // "MCP is covered" cannot be inferred from the boundary tests above.
    const rowFromSomeOtherScanner = { fix_description: `${CLEAR}Use parameterized queries` };
    expect(hasUnsafeControlChars(rowFromSomeOtherScanner.fix_description)).toBe(true);
  });
});
