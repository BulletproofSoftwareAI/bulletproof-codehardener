/**
 * NFR-SB-C002 — THE REST CONTRACT GATE.
 *
 * The requirement, verbatim (docs/BRD-scanner-blindness.md:741):
 *
 *   "REST response shapes MUST be additive. Existing consumers (dashboard, CLI,
 *    MCP clients, n8n) MUST continue to function without change, and
 *    `openapi.yaml` MUST be updated by hand to match."
 *
 * and its verification column, also verbatim, which names TWO tests:
 *
 *   "Contract test: a consumer reading only pre-existing fields still works;
 *    spec/response agreement test"
 *
 * Neither existed. `openapi.yaml` is hand-maintained (it says so at
 * `openapi.yaml:404`), the coverage fields were hand-added to it, and the ONLY
 * automated tie between the spec and the code was
 * `skip-reason-dashboard-parity.test.ts`, which compares exactly one enum. Every
 * other field in the published schema agreed with the shipped response by
 * inspection and was enforced by nothing.
 *
 * ── The two tests, and what each is allowed to conclude ──────────────────────
 *
 * 1. SPEC/RESPONSE AGREEMENT (`describe` block 1). The REAL `getScan` handler is
 *    invoked against a mocked database, its `sendSuccess` payload is taken
 *    through `JSON.parse(JSON.stringify(...))` — the wire form, so a key whose
 *    value is `undefined` is genuinely absent exactly as a client would see it —
 *    and that object is walked against the `ScanDetail` schema parsed out of
 *    `backend/openapi.yaml`. BOTH directions:
 *      · a key served but not declared  → the spec is stale;
 *      · a property declared but never served by ANY fixture → the spec
 *        describes a field the code does not have;
 *      · a declared `type`/`enum` the value violates → the spec lies about it.
 *    This is what makes the gate catch drift on ANY field rather than the one
 *    enum that already had parity.
 *
 * 2. CONSUMER COMPATIBILITY / ADDITIVITY (`describe` block 2). The pre-coverage
 *    response shape is frozen below as {@link PRE_COVERAGE_SCAN}, transcribed
 *    from `git show 2c845b0632048e2ae3f0a15ad034536568936711:backend/src/
 *    controllers/scans.controller.ts` — the commit immediately BEFORE 75c120fd
 *    ("[REQ-SB-067] stop fabricating per-analyzer file coverage"), which is the
 *    first commit of this workflow to touch `transformScan`. A simulated legacy
 *    consumer reads ONLY those fields and must still produce its summary.
 *
 * ── THREE DELIBERATE, BRD-MANDATED BREAKS FROM STRICT ADDITIVITY ─────────────
 * Additivity is NOT unconditionally true today, and this file says so out loud
 * rather than being written around it. See {@link DELIBERATE_DIVERGENCES}: three
 * fields changed presence or type because BRD Z.2 clause 3 named the old
 * behaviour (`evidence.filesAnalyzed || 0`) non-compliant — coercing "not
 * measured" to a measured zero. Each is pinned to its NEW behaviour by an
 * explicit assertion, so the exception is a specification and not a hole. Any
 * FOURTH such change fails this suite.
 *
 * No dependency was added. `js-yaml` is already a backend dependency
 * (`package.json` "js-yaml": "^5.2.2", imported by
 * `src/services/prompt-parser/file-parser.ts:12`); the schema walk below is
 * hand-written rather than delegated to a JSON-Schema validator, because a
 * validator answers "is this document valid?" and the question here is the
 * two-directional "do these two descriptions of one shape differ, and where?".
 *
 * No git, no network, no running stack. Runs on a depth-1 CI clone.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
// Named import, not the default one used by `file-parser.ts`: vitest resolves the
// package's ESM entry (`dist/js-yaml.mjs`), which exports no default.
import { load as loadYaml } from 'js-yaml';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

vi.mock('../services/queue/scan.queue.js', () => ({
  addScanJob: vi.fn().mockResolvedValue(undefined),
}));

import { getScan } from '../controllers/scans.controller.js';
import { calculateQualityScore } from '../services/assurance/quality-score.js';

// ─────────────────────────────────────────────────────────────────────────────
// The spec, parsed
// ─────────────────────────────────────────────────────────────────────────────

const OPENAPI_FILE = path.resolve(__dirname, '..', '..', 'openapi.yaml');

type SchemaNode = Record<string, any>;

const spec = loadYaml(readFileSync(OPENAPI_FILE, 'utf8')) as SchemaNode;
const SCHEMAS: Record<string, SchemaNode> = spec?.components?.schemas ?? {};

/**
 * The schema the spec itself binds to `GET /scans/{id}` — read through the path
 * item rather than hardcoded, so renaming the schema without repointing the
 * endpoint (or repointing the endpoint at a schema that does not exist) is a
 * failure here and not a silent no-op.
 */
function scanDetailRef(): SchemaNode {
  const ref = spec?.paths?.['/scans/{id}']?.get?.responses?.['200']
    ?.content?.['application/json']?.schema;
  if (!ref || typeof ref.$ref !== 'string') {
    throw new Error(
      'openapi.yaml no longer binds a response schema to GET /scans/{id}. This gate '
      + 'compares the shipped response against THAT schema; with no binding there is '
      + 'nothing to compare and the contract is undocumented.',
    );
  }
  return ref;
}

/** Follow `$ref` chains within `#/components/schemas`. Throws on a dangling ref. */
function refName(ref: string): string {
  const prefix = '#/components/schemas/';
  if (!ref.startsWith(prefix)) throw new Error(`unsupported $ref form: ${ref}`);
  return ref.slice(prefix.length);
}

/**
 * Resolve a schema node to `{ node, name }`, where `name` is the stable label
 * used to key documented-vs-observed property sets. A `$ref` adopts the name of
 * the schema it points at, so `ScanDetail.scannerResults[]` and any other user of
 * `ScannerResult` contribute to ONE set of documented properties.
 */
function named(schema: SchemaNode, fallback: string): { node: SchemaNode; name: string } {
  if (typeof schema.$ref === 'string') {
    const n = refName(schema.$ref);
    const node = SCHEMAS[n];
    if (!node) throw new Error(`dangling $ref in openapi.yaml: ${schema.$ref}`);
    return named(node, n);
  }
  return { node: schema, name: fallback };
}

/** Branches of a `oneOf`/`allOf`, or the node itself. `null` branches excluded. */
function branches(node: SchemaNode): SchemaNode[] | null {
  const list: SchemaNode[] | undefined = node.oneOf ?? node.anyOf ?? node.allOf;
  if (!Array.isArray(list)) return null;
  return list;
}

/** Every declared property, as `SchemaName.prop` / `SchemaName.prop.sub` keys. */
function documentedProperties(): Set<string> {
  const out = new Set<string>();
  const seen = new Set<string>();

  function walk(schema: SchemaNode, fallback: string): void {
    const { node, name } = named(schema, fallback);
    if (seen.has(name)) return;
    seen.add(name);

    const list = branches(node);
    if (list) {
      for (const [i, branch] of list.entries()) {
        if (branch.type === 'null') continue;
        walk(branch, `${name}|${i}`);
      }
    }
    if (node.properties) {
      for (const [prop, sub] of Object.entries(node.properties as Record<string, SchemaNode>)) {
        out.add(`${name}.${prop}`);
        walk(sub, `${name}.${prop}`);
      }
    }
    if (node.items) walk(node.items, `${name}[]`);
  }

  walk(scanDetailRef(), 'ScanDetail');
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// The walker: one response value against one schema node, both directions
// ─────────────────────────────────────────────────────────────────────────────

interface Disagreement {
  /** JSON-pointer-ish location in the RESPONSE. */
  at: string;
  problem: string;
}

function jsonType(v: unknown): string {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  return typeof v;
}

/** Declared types, normalised: `type: [x, 'null']`, `nullable: true`, or a scalar. */
function declaredTypes(node: SchemaNode): string[] | null {
  const t = node.type;
  const out = t === undefined ? [] : Array.isArray(t) ? [...t] : [t];
  if (node.nullable === true && !out.includes('null')) out.push('null');
  return out.length > 0 ? out : null;
}

function typeSatisfied(actual: string, declared: string[]): boolean {
  if (declared.includes(actual)) return true;
  // An integer is a number; the reverse is not true.
  if (actual === 'integer' && declared.includes('number')) return true;
  return false;
}

/**
 * Compare one value against one schema node. Appends every disagreement found
 * (it does not stop at the first) and records which documented properties the
 * value actually exercised.
 */
function compare(
  value: unknown,
  schema: SchemaNode,
  at: string,
  fallbackName: string,
  found: Disagreement[],
  observed: Set<string>,
): void {
  const { node, name } = named(schema, fallbackName);

  const list = branches(node);
  if (list && (node.oneOf || node.anyOf)) {
    // A union: accept the value if ANY branch fits cleanly. Otherwise report the
    // closest branch's disagreements, which is the actionable diagnosis.
    let best: { found: Disagreement[]; observed: Set<string> } | null = null;
    for (const [i, branch] of list.entries()) {
      const bFound: Disagreement[] = [];
      const bObserved = new Set<string>();
      compare(value, branch, at, `${name}|${i}`, bFound, bObserved);
      if (bFound.length === 0) {
        for (const o of bObserved) observed.add(o);
        return;
      }
      if (best === null || bFound.length < best.found.length) {
        best = { found: bFound, observed: bObserved };
      }
    }
    if (best) found.push(...best.found);
    return;
  }
  if (list && node.allOf) {
    if (value === null && node.nullable === true) return;
    for (const [i, branch] of list.entries()) {
      compare(value, branch, at, `${name}&${i}`, found, observed);
    }
    return;
  }

  const declared = declaredTypes(node);
  const actual = jsonType(value);

  if (declared && !typeSatisfied(actual, declared)) {
    found.push({
      at,
      problem: `served a ${actual} (${JSON.stringify(value)?.slice(0, 60)}); `
        + `openapi.yaml declares type ${JSON.stringify(declared)}`,
    });
    return;
  }
  if (value === null) return;

  if (Array.isArray(node.enum) && !node.enum.includes(value as never)) {
    found.push({
      at,
      problem: `served ${JSON.stringify(value)}, which is not in the declared enum `
        + `${JSON.stringify(node.enum)}`,
    });
    return;
  }

  if (actual === 'object') {
    const props = (node.properties ?? {}) as Record<string, SchemaNode>;
    if (!node.properties) {
      found.push({
        at,
        problem: 'the response carries an object here but openapi.yaml declares no '
          + '`properties` for it, so every one of its fields is undocumented',
      });
      return;
    }
    for (const [key, sub] of Object.entries(value as Record<string, unknown>)) {
      const declaredProp = props[key];
      if (!declaredProp) {
        found.push({ at: `${at}.${key}`, problem: 'served by the API, absent from openapi.yaml' });
        continue;
      }
      observed.add(`${name}.${key}`);
      compare(sub, declaredProp, `${at}.${key}`, `${name}.${key}`, found, observed);
    }
    for (const req of (node.required ?? []) as string[]) {
      if (!Object.prototype.hasOwnProperty.call(value as object, req)) {
        found.push({
          at: `${at}.${req}`,
          problem: 'declared REQUIRED in openapi.yaml but absent from the response',
        });
      }
    }
    return;
  }

  if (actual === 'array') {
    if (!node.items) {
      found.push({ at, problem: 'array served but openapi.yaml declares no `items` schema' });
      return;
    }
    (value as unknown[]).forEach((el, i) => {
      compare(el, node.items, `${at}[${i}]`, `${name}[]`, found, observed);
    });
  }
}

const render = (ds: Disagreement[]) => ds.map((d) => `  ${d.at} — ${d.problem}`).sort().join('\n');

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures: the two shipped responses, produced by the REAL handler
// ─────────────────────────────────────────────────────────────────────────────

const SCAN = '33333333-3333-3333-3333-333333333333';
const PROJECT = '44444444-4444-4444-4444-444444444444';
const OWNER = '11111111-1111-1111-1111-111111111111';
const ATTESTATION = '55555555-5555-5555-5555-555555555555';

/**
 * Deliberately exercises every optional branch of `transformScan` at once:
 *  · a MEASURED analyzer (success + `coverageSource: 'scanner'`) carrying every
 *    optional evidence key, so `filesScanned` and the full `evidence` object are
 *    present and no documented property goes unobserved;
 *  · a SKIPPED analyzer with a `skipReason`/`skipHint`, which is also a coverage
 *    GAP (`tool_not_installed` on a DEEP analyzer) so `coverage.gaps[]` is
 *    non-empty and `CoverageGap` is exercised;
 *  · an ERRORED analyzer, so `error` is present and `kind: 'errored'` appears;
 *  · the `_file_inventory` pseudo-scanner, so `fileInventory` is present.
 */
const MAXIMAL_SCANNERS = [
  {
    scanner: '_file_inventory',
    success: true,
    skipped: false,
    findings: 0,
    duration: 40,
    evidence: {
      filesAnalyzed: 412,
      coverageSource: 'scanner',
      checksPerformed: ['typescript: 210', 'python: 202'],
      targetsAnalyzed: ['.ts', '.py'],
      leftOut: [{
        rule: 'file-inventory.skip-dir-node-modules', what: 'files under node_modules/', why: 'installed dependencies',
        source: 'file-walk.ts DEFAULT_EXCLUDED_DIRS', count: 1200, countKind: 'exact', unit: 'files', examples: ['node_modules'],
      }],
    },
  },
  {
    scanner: '_finding_intake',
    success: true,
    findings: 0,
    duration: 0,
    evidence: {
      scanScope: '1 duplicate finding(s) within this scan were stored once',
      leftOut: [{
        rule: 'finding-intake.in-scan-duplicate', what: 'duplicate findings', why: 'counted once',
        source: 'the pipeline', count: 1, unit: 'findings',
      }],
    },
  },
  {
    scanner: 'gitleaks',
    success: true,
    skipped: false,
    findings: 2,
    duration: 1200,
    evidence: {
      filesAnalyzed: 412,
      coverageSource: 'scanner',
      rulesEvaluated: 164,
      checksPerformed: ['Hardcoded credential detection'],
      scanScope: 'Full source tree',
      toolVersion: '8.18.0',
      detectionMethod: 'regex + entropy',
      configuration: 'default ruleset',
      targetsAnalyzed: ['src/'],
      sbomPackages: [
        { name: 'left-pad', version: '1.3.0', type: 'npm', language: 'javascript', license: 'MIT' },
      ],
      leftOut: [{
        rule: 'gitleaks.allowlist-paths', what: 'files matching the allowlist', why: 'test fixtures',
        source: 'scanner-configs/gitleaks.toml [allowlist] paths', count: null, unit: 'files',
      }, {
        rule: 'gitleaks.history-depth', what: 'commits older than the last 100', why: 'bounded run time',
        source: 'the adapter: --log-opts', count: 4, countKind: 'lower-bound', unit: 'commits', examples: ['a5d065f9'],
      }],
    },
  },
  {
    scanner: 'opengrep',
    success: true,
    skipped: true,
    skipReason: 'tool_not_installed',
    skipHint: 'Install opengrep in the scanner image to restore deep static coverage.',
    findings: 0,
    duration: 3,
  },
  {
    scanner: 'trivy',
    success: false,
    skipped: false,
    findings: 0,
    duration: 800,
    error: 'registry authentication failed',
  },
];

const MAXIMAL_ROW = {
  id: SCAN,
  project_id: PROJECT,
  project_name: 'demo',
  status: 'completed',
  profile: 'deep',
  scan_type: 'deep',
  score: 600,
  score_raw: 780,
  quality_level: 'moderate',
  findings_count: { critical: 0, high: 1, medium: 2, low: 3, info: 4, total: 10 },
  scanners_executed: MAXIMAL_SCANNERS,
  tools_executed: '4',
  duration: 2043,
  branch: 'main',
  commit_sha: 'a5d065f9',
  error_message: null,
  trigger_type: 'api',
  started_at: '2026-08-01T00:00:00.000Z',
  completed_at: '2026-08-01T00:00:02.043Z',
  created_at: '2026-08-01T00:00:00.000Z',
};

/**
 * REQ-SB-061: the zero-coverage hard FAIL. Analyzers succeeded, read nothing;
 * the read path serves the terminal `unknown` verdict at 600. The stored pair
 * is deliberately laundered (1000 / excellent) so anything the contract arm
 * sees came from the persisted assessment, not an echo of the row. Without
 * this fixture the corpus never put `unknown` through the enum comparison —
 * which is how the 2026-08-15 CISO re-review's N2 (spec enums omitting the
 * gate's trigger value) stayed green (see that review's C8/N1/N2 lineage).
 */
const ZERO_COVERAGE_SCANNERS = [
  { scanner: 'semgrep', success: true, skipped: false, findings: 0, duration: 10,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  // The denominator: audit evidence, not an analyzer.
  { scanner: '_file_inventory', success: true, skipped: false, findings: 0, duration: 1,
    evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
];

const ZERO_COVERAGE_ROW = {
  ...MAXIMAL_ROW,
  score: 1000,
  score_raw: 1000,
  quality_level: 'excellent',
  scanners_executed: ZERO_COVERAGE_SCANNERS,
  coverage_assessment: JSON.parse(JSON.stringify(
    calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      undefined,
      ZERO_COVERAGE_SCANNERS
    ).coverage
  )),
};

/** A freshly created scan: every optional branch of `transformScan` NOT taken. */
const MINIMAL_ROW = {
  id: SCAN,
  project_id: PROJECT,
  project_name: null,
  status: 'pending',
  profile: null,
  scan_type: null,
  score: null,
  score_raw: null,
  quality_level: null,
  findings_count: null,
  scanners_executed: null,
  tools_executed: null,
  duration: null,
  branch: null,
  commit_sha: null,
  error_message: null,
  trigger_type: null,
  started_at: null,
  completed_at: null,
  created_at: '2026-08-01T00:00:00.000Z',
};

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

/**
 * Drive the REAL `getScan` and return its payload AS A CLIENT SEES IT — through
 * `JSON.stringify`, so a key whose value is `undefined` is genuinely absent
 * rather than present-and-undefined. The absent/zero distinction REQ-SB-067
 * turns on is only observable in this form.
 */
async function shippedScanDetail(row: Record<string, unknown>, rich: boolean): Promise<any> {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = sqlText(q);
    if (t.includes('as findings_summary')) {
      return Promise.resolve({
        rows: [{
          ...row,
          findings_summary: rich
            ? [{ id: 'f1', severity: 'high', title: 'Hardcoded key', scanner: 'gitleaks', status: 'open' }]
            : null,
        }],
      });
    }
    if (t.includes('f.file_path as path')) {
      return Promise.resolve({
        rows: rich
          ? [{ path: 'src/index.ts', total_findings: 3, open_findings: 2, resolved_findings: 1, scanners: ['gitleaks'] }]
          : [],
      });
    }
    if (t.includes('as scanner_name')) {
      return Promise.resolve({ rows: rich ? [{ scanner_name: 'gitleaks', open_count: 2 }] : [] });
    }
    if (t.includes('FROM attestations WHERE scan_id')) {
      return Promise.resolve({
        rows: rich ? [{ id: ATTESTATION, created_at: '2026-08-01T00:00:03.000Z' }] : [],
      });
    }
    if (t.includes('AS false_positive')) {
      return Promise.resolve({
        rows: [rich
          ? { false_positive: 2, deferred: 1, ignored: 1, fixed: 3 }
          : { false_positive: 0, deferred: 0, ignored: 0, fixed: 0 }],
      });
    }
    return Promise.resolve({ rows: [] });
  });

  const res = mockRes();
  await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);
  return JSON.parse(JSON.stringify(res.json.mock.calls[0][0].data));
}

beforeEach(() => vi.clearAllMocks());

// ═════════════════════════════════════════════════════════════════════════════
// TEST 1 of 2 — "spec/response agreement test" (NFR-SB-C002 verification column)
// ═════════════════════════════════════════════════════════════════════════════

describe('NFR-SB-C002 — the shipped GET /scans/{id} response agrees with openapi.yaml', () => {
  it('the spec and the handler were both actually loaded (non-vacuity guard)', async () => {
    // A comparator that silently compared nothing would pass every assertion
    // below. Anchor on both ends before trusting any of them.
    expect(Object.keys(SCHEMAS)).toContain('ScanDetail');
    expect(documentedProperties().size).toBeGreaterThanOrEqual(30);

    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    expect(Object.keys(body).length).toBeGreaterThanOrEqual(20);
    expect(body.scannerResults).toHaveLength(3); // `_file_inventory` and `_finding_intake` filtered out
    expect(body.coverage.gaps.length).toBeGreaterThan(0);
  });

  it('serves no field that openapi.yaml does not declare (fully populated scan)', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const found: Disagreement[] = [];
    compare(body, scanDetailRef(), '$', 'ScanDetail', found, new Set());

    expect(
      render(found),
      'The shipped response and the hand-maintained openapi.yaml disagree. Every line '
      + 'below is either an undocumented field, a declared field the response violates, '
      + 'or a required field the response omits. openapi.yaml is written by hand '
      + '(openapi.yaml:404) — nothing regenerates it, so this is the only thing that '
      + 'notices.',
    ).toBe('');
  });

  it('serves no field that openapi.yaml does not declare (freshly created scan)', async () => {
    // The `createScan` / `cancelScan` shape: every optional branch NOT taken. It
    // is the case where a `required:` list is actually load-bearing.
    const body = await shippedScanDetail(MINIMAL_ROW, false);
    const found: Disagreement[] = [];
    compare(body, scanDetailRef(), '$', 'ScanDetail', found, new Set());

    expect(render(found), 'A scan with no results disagrees with openapi.yaml.').toBe('');
  });

  it('serves no field that openapi.yaml does not declare (zero-coverage hard FAIL)', async () => {
    const body = await shippedScanDetail(ZERO_COVERAGE_ROW, false);
    // Non-vacuity first: this arm exists to put the terminal verdict through
    // the enum comparison. If the fixture stops producing `unknown`, the arm
    // is comparing the same values the other two already cover.
    expect(body.score).toBe(600);
    expect(body.qualityLevel).toBe('unknown');
    expect(body.riskLevel).toBe('unknown');

    const found: Disagreement[] = [];
    compare(body, scanDetailRef(), '$', 'ScanDetail', found, new Set());

    expect(
      render(found),
      'The REQ-SB-061 hard-FAIL response disagrees with openapi.yaml — the '
      + 'contract is denying the very value the CI gate triggers on (N2).',
    ).toBe('');
  });

  it('declares no field the API never serves', async () => {
    // The other direction. A property removed from the code but left in the spec
    // reads to a consumer as available and is not, which is the same defect as an
    // undocumented field with the blame reversed.
    const observed = new Set<string>();
    for (const [row, rich] of [[MAXIMAL_ROW, true], [MINIMAL_ROW, false]] as const) {
      const body = await shippedScanDetail(row as Record<string, unknown>, rich);
      compare(body, scanDetailRef(), '$', 'ScanDetail', [], observed);
    }

    const unserved = [...documentedProperties()].filter((p) => !observed.has(p)).sort();
    expect(
      unserved,
      'These properties are documented in openapi.yaml but were served by NEITHER the '
      + 'fully-populated nor the freshly-created scan response. Either the field was '
      + 'removed/renamed in the controller and the spec was not updated, or it is real '
      + 'and the fixtures above must be extended to exercise it — a documented field no '
      + 'fixture reaches is a field this gate is not actually checking.',
    ).toEqual([]);
  });

  it('every served skipReason is a member of the published enum', async () => {
    // Overlaps `skip-reason-dashboard-parity.test.ts` on purpose: that test
    // compares DECLARATIONS, this one compares a declaration against a VALUE that
    // actually crossed the wire, which is the only check that fails when the
    // controller starts emitting a reason no declaration knows about.
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const served = body.scannerResults
      .map((r: any) => r.skipReason)
      .filter((r: unknown): r is string => typeof r === 'string');

    expect(served.length).toBeGreaterThan(0);
    for (const reason of served) {
      expect(SCHEMAS.SkipReason.enum).toContain(reason);
    }
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// TEST 2 of 2 — "a consumer reading only pre-existing fields still works"
// ═════════════════════════════════════════════════════════════════════════════

/**
 * The pre-coverage response shape, transcribed field-for-field from
 * `transformScan` at commit 2c845b0632048e2ae3f0a15ad034536568936711 — the
 * parent of 75c120fd, this workflow's first commit to touch that function.
 *
 * Values are the JS `typeof`-style types a consumer could rely on THEN. `?`
 * suffixes a key that was already conditional then, so its absence now is not a
 * regression. Everything without `?` was unconditionally present in a fully
 * populated response and must still be.
 */
type BaselineType = 'string' | 'number' | 'boolean' | 'object' | 'array';

interface BaselineField {
  /** Types the pre-coverage response could produce for this key. */
  types: BaselineType[];
  /** True when `null` was already a possible value before the coverage work. */
  nullable?: boolean;
}

const b = (types: BaselineType[], nullable = false): BaselineField => ({ types, nullable });

const PRE_COVERAGE_SCAN: Record<string, BaselineField> = {
  id: b(['string']),
  projectId: b(['string']),
  projectName: b(['string']),
  status: b(['string']),
  scanType: b(['string']),
  score: b(['number'], true),
  scoreRaw: b(['number'], true),
  qualityLevel: b(['string'], true),
  findingsCount: b(['object']),
  toolsExecuted: b(['number']),
  duration: b(['number'], true),
  branch: b(['string'], true),
  commit: b(['string'], true),
  triggeredBy: b(['string'], true),
  startedAt: b(['string'], true),
  completedAt: b(['string'], true),
  createdAt: b(['string']),
  findingsSummary: b(['array'], true),
  scannerResults: b(['array']),
  filesScanned: b(['array']),
  fileInventory: b(['object']),
  attestation: b(['object']),
  dispositionsSummary: b(['object']),
};

const PRE_COVERAGE_FINDINGS_COUNT: Record<string, BaselineField> = {
  critical: b(['number']), high: b(['number']), medium: b(['number']),
  low: b(['number']), info: b(['number']),
};

const PRE_COVERAGE_SCANNER_RESULT: Record<string, BaselineField> = {
  scanner: b(['string']),
  status: b(['string']),
  findingsCount: b(['number']),
  duration: b(['number']),
  filesScanned: b(['number']),
  evidence: b(['object']),
};

const PRE_COVERAGE_EVIDENCE: Record<string, BaselineField> = {
  filesAnalyzed: b(['number']),
  checksPerformed: b(['array']),
  scanScope: b(['string']),
  methodology: b(['string']),
  standards: b(['array']),
  displayName: b(['string']),
  category: b(['string']),
};

const PRE_COVERAGE_FILE_SCANNED: Record<string, BaselineField> = {
  path: b(['string']), findingsCount: b(['number']), totalFindings: b(['number']),
  openFindings: b(['number']), resolvedFindings: b(['number']), scanners: b(['array']),
};

const PRE_COVERAGE_FILE_INVENTORY: Record<string, BaselineField> = {
  totalFiles: b(['number']), breakdown: b(['array']), extensions: b(['array']),
};

const PRE_COVERAGE_ATTESTATION: Record<string, BaselineField> = {
  id: b(['string']), createdAt: b(['string']),
};

const PRE_COVERAGE_DISPOSITIONS: Record<string, BaselineField> = {
  skippedScannerCount: b(['number']), totalDismissed: b(['number']), byStatus: b(['object']),
};

/**
 * THE THREE DELIBERATE BREAKS FROM STRICT ADDITIVITY, and the requirement that
 * ordered each. They are listed — not silently tolerated — because NFR-SB-C006
 * requires a changed semantic to be visible, and because the alternative (a
 * blanket "presence changes are fine") would disarm this gate for the fourth one.
 *
 * Each is additionally PINNED by its own assertion further down, so the new
 * behaviour is specified here rather than merely excused.
 */
const DELIBERATE_DIVERGENCES: ReadonlyArray<{ field: string; wasl: string; now: string; req: string }> = [
  {
    field: 'scannerResults[].filesScanned',
    wasl: 'always a number (`evidence.filesAnalyzed || 0`)',
    now: 'OMITTED unless `coverageState === "measured"`',
    req: 'REQ-SB-067 / BRD Z.2 clause 3 — `|| 0` reported a measured zero for an unmeasured analyzer',
  },
  {
    field: 'scannerResults[].evidence.filesAnalyzed',
    wasl: 'always a number (`evidence.filesAnalyzed || 0`)',
    now: 'OMITTED unless `coverageState === "measured"`',
    req: 'REQ-SB-067 — same coercion, same fix, second call site (scans.controller.ts:180)',
  },
  {
    field: 'fileInventory.totalFiles',
    wasl: 'always a number (`|| 0`)',
    now: 'number | null — null when the inventory census recorded no count',
    req: 'REQ-SB-SEC-056 / BRD Z.2 clause 3 (scans.controller.ts:145)',
  },
];

/** Compare one object against a frozen baseline. Returns human-readable breaks. */
function additivityBreaks(
  actual: Record<string, unknown> | undefined,
  baseline: Record<string, BaselineField>,
  at: string,
  exempt: ReadonlySet<string> = new Set(),
): string[] {
  const out: string[] = [];
  if (actual === undefined || actual === null) {
    return [`${at} — the whole object is absent; a pre-coverage consumer read it`];
  }
  for (const [key, spec_] of Object.entries(baseline)) {
    const where = `${at}.${key}`;
    if (!Object.prototype.hasOwnProperty.call(actual, key)) {
      if (exempt.has(key)) continue;
      out.push(`${where} — REMOVED or RENAMED; a pre-coverage consumer read this key`);
      continue;
    }
    const v = actual[key];
    if (v === null) {
      if (!spec_.nullable) {
        out.push(`${where} — served null; the pre-coverage response never did, so a `
          + 'consumer doing arithmetic or string work on it now breaks');
      }
      continue;
    }
    const t: BaselineType = Array.isArray(v) ? 'array' : (typeof v as BaselineType);
    if (!spec_.types.includes(t)) {
      out.push(`${where} — TYPE NARROWED/CHANGED: served ${t}, pre-coverage consumers `
        + `read ${spec_.types.join('|')}`);
    }
  }
  return out;
}

describe('NFR-SB-C002 — a consumer reading only pre-existing fields still works', () => {
  it('the baseline was transcribed, not left empty (non-vacuity guard)', () => {
    expect(Object.keys(PRE_COVERAGE_SCAN).length).toBe(23);
    // Anchored on three fields from different parts of the pre-coverage shape so
    // a mass deletion cannot leave this guard green.
    expect(PRE_COVERAGE_SCAN).toHaveProperty('scoreRaw');
    expect(PRE_COVERAGE_SCAN).toHaveProperty('dispositionsSummary');
    expect(PRE_COVERAGE_SCANNER_RESULT).toHaveProperty('evidence');
  });

  it('no top-level field was removed, renamed, or had its type narrowed', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    expect(additivityBreaks(body, PRE_COVERAGE_SCAN, '$').join('\n')).toBe('');
    expect(additivityBreaks(body.findingsCount, PRE_COVERAGE_FINDINGS_COUNT, '$.findingsCount').join('\n')).toBe('');
    expect(additivityBreaks(body.filesScanned[0], PRE_COVERAGE_FILE_SCANNED, '$.filesScanned[0]').join('\n')).toBe('');
    expect(additivityBreaks(body.attestation, PRE_COVERAGE_ATTESTATION, '$.attestation').join('\n')).toBe('');
    expect(additivityBreaks(body.dispositionsSummary, PRE_COVERAGE_DISPOSITIONS, '$.dispositionsSummary').join('\n')).toBe('');
  });

  it('no scannerResults field was removed, renamed, or had its type narrowed', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    // `filesScanned` / `evidence.filesAnalyzed` are exempted ONLY by presence, and
    // ONLY here — their new absence rule is pinned by the next test rather than
    // waved through.
    const exemptResult = new Set(['filesScanned']);
    const exemptEvidence = new Set(['filesAnalyzed']);

    const breaks: string[] = [];
    body.scannerResults.forEach((r: any, i: number) => {
      breaks.push(...additivityBreaks(r, PRE_COVERAGE_SCANNER_RESULT, `$.scannerResults[${i}]`, exemptResult));
      breaks.push(...additivityBreaks(r.evidence, PRE_COVERAGE_EVIDENCE, `$.scannerResults[${i}].evidence`, exemptEvidence));
    });
    expect(breaks.join('\n')).toBe('');
  });

  it('the three deliberate divergences are exactly those three, and behave as specified', async () => {
    expect(DELIBERATE_DIVERGENCES).toHaveLength(3);
    const body = await shippedScanDetail(MAXIMAL_ROW, true);

    for (const r of body.scannerResults) {
      if (r.coverageState === 'measured') {
        // Divergences 1 and 2, in the direction that must NOT have changed: a
        // measured analyzer still carries the number a pre-coverage consumer read.
        expect(typeof r.filesScanned, `${r.scanner}`).toBe('number');
        expect(typeof r.evidence.filesAnalyzed, `${r.scanner}`).toBe('number');
      } else {
        // Divergences 1 and 2 themselves: absence is STRUCTURAL, so `JSON.stringify`
        // dropped the key and a client sees it missing rather than `undefined`.
        expect(r.coverageState).toBe('not_measured');
        expect(Object.prototype.hasOwnProperty.call(r, 'filesScanned'), `${r.scanner}`).toBe(false);
        expect(Object.prototype.hasOwnProperty.call(r.evidence, 'filesAnalyzed'), `${r.scanner}`).toBe(false);
      }
    }
    // At least one of each, or the loop above asserted nothing.
    expect(body.scannerResults.some((r: any) => r.coverageState === 'measured')).toBe(true);
    expect(body.scannerResults.some((r: any) => r.coverageState === 'not_measured')).toBe(true);

    // Divergence 3: the widened type, pinned in both directions.
    expect(additivityBreaks(body.fileInventory, PRE_COVERAGE_FILE_INVENTORY, '$.fileInventory').join('\n')).toBe('');
    const uncounted = await shippedScanDetail(
      {
        ...MAXIMAL_ROW,
        scanners_executed: [
          { scanner: '_file_inventory', success: true, findings: 0, duration: 40, evidence: { checksPerformed: [], targetsAnalyzed: [] } },
          ...MAXIMAL_SCANNERS.slice(1),
        ],
      },
      true,
    );
    expect(uncounted.fileInventory.totalFiles).toBeNull();
  });

  it('a pre-coverage consumer still renders the scan without touching a new field', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);

    // A transcription of what the pre-coverage dashboard/CLI did with this
    // payload: read the score, sum the severities, count the analyzers, list the
    // files. It knows nothing about `coverage`, `coverageState` or `skipHint`.
    const summary = legacyConsumer(body);

    expect(summary.headline).toBe('demo — deep scan: 600/1000 (moderate)');
    expect(summary.openFindings).toBe(10);
    expect(summary.analyzers).toBe(3);
    expect(summary.topFile).toBe('src/index.ts');
    expect(summary.attestedAt).toBe('2026-08-01T00:00:03.000Z');
    expect(summary.dismissed).toBe(7);
  });

  it('a pre-coverage consumer survives the freshly-created scan too', async () => {
    const body = await shippedScanDetail(MINIMAL_ROW, false);
    const summary = legacyConsumer(body);
    expect(summary.headline).toBe(' — standard scan: unscored');
    expect(summary.openFindings).toBe(0);
    expect(summary.analyzers).toBe(0);
  });
});

/**
 * The simulated legacy consumer. It reads ONLY keys in {@link PRE_COVERAGE_SCAN}
 * and its sub-baselines, and it is deliberately written the un-defensive way a
 * real pre-coverage client was: `.length` on arrays it expected to exist,
 * arithmetic on numbers it expected to be numbers. A removed field surfaces as a
 * TypeError, a narrowed one as a wrong answer.
 */
function legacyConsumer(scan: any): {
  headline: string; openFindings: number; analyzers: number;
  topFile: string | null; attestedAt: string | null; dismissed: number;
} {
  const f = scan.findingsCount;
  const openFindings = f.critical + f.high + f.medium + f.low + f.info;
  const headline = scan.score === null
    ? `${scan.projectName} — ${scan.scanType} scan: unscored`
    : `${scan.projectName} — ${scan.scanType} scan: ${scan.score}/1000 (${scan.qualityLevel})`;

  return {
    headline,
    openFindings,
    analyzers: (scan.scannerResults ?? []).length,
    topFile: (scan.filesScanned ?? []).length > 0 ? scan.filesScanned[0].path : null,
    attestedAt: scan.attestation ? scan.attestation.createdAt : null,
    dismissed: scan.dispositionsSummary ? scan.dispositionsSummary.totalDismissed : 0,
  };
}

// ═════════════════════════════════════════════════════════════════════════════
// NON-VACUITY — each gate above is shown to FAIL when the thing it protects breaks
// ═════════════════════════════════════════════════════════════════════════════
//
// A contract test that cannot fail is worse than no contract test: it converts
// "nobody checked" into "something checked and it was fine". Each case below
// mutates a DEEP CLONE of the spec or of the response and asserts the machinery
// reports the break — nothing on disk is touched.

describe('NFR-SB-C002 — the gates are not vacuous', () => {
  const clonedSpec = () => structuredClone(SCHEMAS) as Record<string, SchemaNode>;

  /** Re-run the comparator against a mutated copy of the schema set. */
  function compareAgainst(body: unknown, mutated: Record<string, SchemaNode>): Disagreement[] {
    const saved = { ...SCHEMAS };
    for (const k of Object.keys(SCHEMAS)) delete SCHEMAS[k];
    Object.assign(SCHEMAS, mutated);
    try {
      const found: Disagreement[] = [];
      compare(body, { $ref: '#/components/schemas/ScanDetail' }, '$', 'ScanDetail', found, new Set());
      return found;
    } finally {
      for (const k of Object.keys(SCHEMAS)) delete SCHEMAS[k];
      Object.assign(SCHEMAS, saved);
    }
  }

  it('a field dropped from the spec is reported as undocumented', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = clonedSpec();
    delete mutated.ScanDetail.properties.score;
    mutated.ScanDetail.required = mutated.ScanDetail.required.filter((r: string) => r !== 'score');

    const found = compareAgainst(body, mutated);
    expect(found.map((d) => d.at)).toContain('$.score');
  });

  it('a type changed in the spec is reported as a mismatch', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = clonedSpec();
    mutated.ScanDetail.properties.toolsExecuted = { type: 'string' };

    const found = compareAgainst(body, mutated);
    expect(found.find((d) => d.at === '$.toolsExecuted')?.problem).toContain('declares type');
  });

  it('a nested field changed in the spec is reported (drift is not top-level-only)', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = clonedSpec();
    delete mutated.ScannerResult.properties.duration;
    mutated.ScannerResult.required = mutated.ScannerResult.required.filter((r: string) => r !== 'duration');

    const found = compareAgainst(body, mutated);
    expect(found.map((d) => d.at)).toContain('$.scannerResults[0].duration');
  });

  it('a skipReason absent from the published enum is reported', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = clonedSpec();
    mutated.SkipReason.enum = mutated.SkipReason.enum.filter((v: string) => v !== 'tool_not_installed');

    const found = compareAgainst(body, mutated);
    expect(found.some((d) => d.problem.includes('not in the declared enum'))).toBe(true);
  });

  it("removing the terminal 'unknown' verdict from either enum is reported (N2 mutation)", async () => {
    // Proves the zero-coverage contract arm above cannot go green by accident:
    // the pre-fix spec — `unknown` missing from the verdict enums — must be
    // reported as drift on BOTH fields, or the arm passes for want of a
    // comparison rather than because the contract agrees.
    const body = await shippedScanDetail(ZERO_COVERAGE_ROW, false);
    const mutated = clonedSpec();
    const drop = (e: Array<string | null>) => e.filter((v) => v !== 'unknown');
    mutated.ScanDetail.properties.qualityLevel.enum =
      drop(mutated.ScanDetail.properties.qualityLevel.enum as Array<string | null>);
    mutated.ScanDetail.properties.riskLevel.enum =
      drop(mutated.ScanDetail.properties.riskLevel.enum as Array<string | null>);

    const found = compareAgainst(body, mutated);
    for (const at of ['$.qualityLevel', '$.riskLevel']) {
      expect(
        found.some((d) => d.at === at && d.problem.includes('not in the declared enum')),
        `${at}: the pre-N2-fix spec shape must be reported as drift`,
      ).toBe(true);
    }
  });

  it('a spec-only phantom property is caught by the reverse direction', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const observed = new Set<string>();
    compare(body, scanDetailRef(), '$', 'ScanDetail', [], observed);
    // `documentedProperties()` reads the real spec, so simulate the phantom on the
    // documented side — the check is `documented \ observed`.
    const documented = new Set([...documentedProperties(), 'ScanDetail.phantomField']);
    expect([...documented].filter((p) => !observed.has(p))).toEqual(['ScanDetail.phantomField']);
  });

  it('a removed response field is caught by the additivity check', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = structuredClone(body);
    delete mutated.scoreRaw;
    expect(additivityBreaks(mutated, PRE_COVERAGE_SCAN, '$').join('\n')).toContain('REMOVED or RENAMED');
  });

  it('a renamed response field is caught by the additivity check', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = structuredClone(body);
    mutated.triggered_by = mutated.triggeredBy;
    delete mutated.triggeredBy;
    expect(additivityBreaks(mutated, PRE_COVERAGE_SCAN, '$').join('\n'))
      .toContain('$.triggeredBy — REMOVED or RENAMED');
  });

  it('a narrowed response type is caught by the additivity check', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = structuredClone(body);
    mutated.toolsExecuted = String(mutated.toolsExecuted); // number → string
    expect(additivityBreaks(mutated, PRE_COVERAGE_SCAN, '$').join('\n'))
      .toContain('TYPE NARROWED/CHANGED');
  });

  it('a newly-nullable response field is caught by the additivity check', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = structuredClone(body);
    mutated.toolsExecuted = null; // was unconditionally a number
    expect(additivityBreaks(mutated, PRE_COVERAGE_SCAN, '$').join('\n')).toContain('served null');
  });

  it('the legacy consumer breaks loudly when a field it reads disappears', async () => {
    const body = await shippedScanDetail(MAXIMAL_ROW, true);
    const mutated = structuredClone(body);
    delete mutated.findingsCount;
    // Not a wrong number quietly rendered — a throw. This is what "still works"
    // is protecting against.
    expect(() => legacyConsumer(mutated)).toThrow();
  });
});
