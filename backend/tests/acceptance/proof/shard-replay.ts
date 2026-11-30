/**
 * REQ-SB-045 — the sharded-path replay rig.
 *
 * WHAT THIS IS FOR. `sharded-path.test.ts` drives the REAL production fan-out
 * (`runLlmVulnScan` → one agent per focus area → `parseFindings` per area →
 * `lightDedupe` → `toNormalizedFindings`) over the REAL §6.1 fixture checkout,
 * with one substitution: the model's ANSWER is replayed from the recorded
 * `reports/llm-scan-ab/fixed.json` arm instead of generated live. Everything
 * else on the path is production code operating on production inputs — the
 * agents' `read_file` calls open the actual files in the pinned checkout, the
 * read log is the real one, and the path-existence oracle is built from the
 * fixture's real inventory.
 *
 * WHY THE ANSWER IS REPLAYED, stated here so the choice is auditable rather
 * than looking like convenience: BRD §6.1 names `reports/llm-scan-ab/fixed.json`
 * the **"Recorded target behavior"** — it is the artifact the BRD itself
 * designates as what a correct review of this fixture produces. Generating it
 * live requires a transport that can read files, which the shipped bridge
 * transport is designed not to be (`llm-vuln-scan.ts` KNOWN RESIDUAL, CISO
 * LOW-2), so a live run of this fixture demonstrates the model's inability to
 * read, not sharding's effect on a finding. See the limitation block at the top
 * of `sharded-path.test.ts`.
 *
 * NOTHING HERE STUBS A READ. `installScanTargetRemap` remaps ONE path —
 * `/scan-target`, the container mount point — onto the fixture checkout, and
 * delegates every other `realpath` call to the real implementation. `readFile`
 * is never spied: the bytes the agent loop surfaces are the fixture's own. That
 * is deliberate. The INC-N fail-closed guard refuses a review whose read log is
 * empty, so a rig that faked reads would either be refused or would be proving
 * nothing; this one satisfies the guard by actually reading.
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { promises as fsp } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { vi } from 'vitest';

import { FIXTURE_PATH } from './fixture-guard.js';

/** The container mount point `llm-vuln-scan.ts:94` confines its agents to. */
export const SCAN_TARGET_MOUNT = '/scan-target';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..');

// ─── The recorded arm ────────────────────────────────────────────────────────

/** One finding as it appears in `reports/llm-scan-ab/fixed.json`. */
export interface RecordedFinding {
  id: string;
  file: string;
  line: number;
  category: string;
  severity: string;
  confidence: number;
  title: string;
  description: string;
  exploit_scenario: string;
  recommendation: string;
}

/**
 * The BRD §6.1 "Recorded target behavior" arm, keyed by its recorded id
 * (`F-01`, `F-02`, …). Read from the repository artifact on every call rather
 * than transcribed into this file, so the replayed text cannot drift from the
 * artifact the BRD names.
 */
export function loadRecordedFixedArm(): Map<string, RecordedFinding> {
  const doc = JSON.parse(
    readFileSync(resolve(REPO_ROOT, 'reports', 'llm-scan-ab', 'fixed.json'), 'utf8'),
  ) as { findings: RecordedFinding[] };
  return new Map(doc.findings.map((f) => [f.id, f]));
}

/**
 * Render a recorded finding as the `<finding>` block the production parser
 * consumes, with optional per-field overrides for the adversarial arms.
 *
 * The tag set and field names mirror `parseFindings`' contract exactly; a field
 * this omitted would be parsed as empty, not defaulted.
 */
export function findingBlock(
  rec: RecordedFinding,
  overrides: Partial<RecordedFinding> = {},
): string {
  const f = { ...rec, ...overrides };
  return [
    '<finding>',
    `<id>${f.id}</id>`,
    `<file>${f.file}</file>`,
    `<line>${f.line}</line>`,
    `<category>${f.category}</category>`,
    `<severity>${f.severity}</severity>`,
    `<confidence>${f.confidence}</confidence>`,
    `<title>${f.title}</title>`,
    `<description>${f.description}</description>`,
    `<exploit_scenario>${f.exploit_scenario}</exploit_scenario>`,
    `<recommendation>${f.recommendation}</recommendation>`,
    '</finding>',
  ].join('\n');
}

/**
 * Drop the final paragraph of a recorded description.
 *
 * Used on the CRITICAL arm of the cross-shard collision so its description is
 * STRICTLY SHORTER than the competing HIGH one. That matters because the defect
 * REQ-SB-045 names resolved collisions by description length alone: with the
 * lengths equal (both would otherwise clamp to `MAX_FIELD_CHARS`) the pre-fix
 * rule would fall back to first-seen order and the mutation proof would turn on
 * dispatch order rather than on the rule under test.
 *
 * F-01's four §6.2 anchors all sit in the paragraphs this KEEPS (the last is
 * `src/api/server.ts:84-94`); the elided paragraph is the closing "Attacker
 * control:" note, which cites nothing.
 */
export function withoutFinalParagraph(description: string): string {
  const paras = description.split('\n\n');
  return paras.slice(0, -1).join('\n\n');
}

// ─── The fixture as the scan target ──────────────────────────────────────────

const INVENTORY_SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.next', 'dist']);

/**
 * The fixture checkout's real file inventory, rooted where production would
 * find it.
 *
 * `enumerateScanTargetFiles` shells `find /scan-target -type f` and returns
 * ABSOLUTE paths, which `buildFindingPathOracle` then strips back to
 * scan-target-relative. Returning the same shape here keeps the oracle's prefix
 * handling on the tested path instead of routing around it. The exclusions
 * mirror that `find` invocation's `-not -path` set.
 */
export function fixtureInventoryAbsolute(root: string = FIXTURE_PATH): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (INVENTORY_SKIP_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        out.push(`${SCAN_TARGET_MOUNT}/${relative(root, join(dir, entry.name))}`);
      }
    }
  };
  walk(root);
  return out;
}

/** True when `rel` names a real file in the pinned fixture checkout. */
export function fixtureHasFile(rel: string): boolean {
  try {
    return statSync(join(FIXTURE_PATH, rel)).isFile();
  } catch {
    return false;
  }
}

/**
 * Point the agent loop's confinement root at the fixture checkout.
 *
 * `runBoundedAgent` resolves `opts.targetDir` (`/scan-target`) with
 * `fs.realpath` once, and `resolveConfined` realpaths it again per tool call;
 * every OTHER realpath — the candidate file, symlink resolution, the containment
 * arithmetic — is delegated to the real implementation, so path confinement is
 * genuinely exercised against a genuine tree. `readFile` is deliberately NOT
 * spied, so tool output is the fixture's real bytes and the read log records
 * real reads.
 *
 * Returns a restore function; callers must invoke it in `afterEach`.
 */
export function installScanTargetRemap(root: string = FIXTURE_PATH): () => void {
  const realRealpath = fsp.realpath.bind(fsp) as (p: string) => Promise<string>;
  const spy = vi.spyOn(fsp, 'realpath').mockImplementation((async (p: unknown) => {
    const asString = String(p);
    if (asString === SCAN_TARGET_MOUNT || asString === `${SCAN_TARGET_MOUNT}/`) {
      return await realRealpath(root);
    }
    return await realRealpath(asString);
  }) as never);
  return () => spy.mockRestore();
}

// ─── The scoping document ────────────────────────────────────────────────────

export interface ThreatModelArea {
  /** A unique marker the replay dispatcher keys on; also the `entry_point` cell. */
  entryPoint: string;
  description: string;
  trustBoundary?: string;
}

/**
 * A stored THREAT_MODEL.md whose section 3 yields exactly the supplied focus
 * areas, in order.
 *
 * `extractFocusAreas` builds each area as `${entry_point} — ${description}`, so
 * the marker in `entryPoint` reaches `buildReviewPrompt`'s user message and the
 * replay dispatcher can identify which shard is calling.
 */
export function threatModelWithAreas(areas: ThreatModelArea[]): string {
  const rows = areas
    .map((a) => `| ${a.entryPoint} | ${a.description} | ${a.trustBoundary ?? 'unauth network → app'} | data |`)
    .join('\n');
  return `# Threat Model: bulletproof-agent-economics

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
${rows}

## 5. Deprioritized
`;
}

// ─── The replay transport ────────────────────────────────────────────────────

function apiText(text: string) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      content: [{ type: 'text', text }],
      stop_reason: 'end_turn',
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

function apiToolUse(name: string, input: Record<string, unknown>) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      content: [{ type: 'tool_use', id: 'tu_1', name, input }],
      stop_reason: 'tool_use',
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

export interface ShardScript {
  /**
   * Scan-target-relative paths this shard's agent reads, in order, before
   * answering. These become REAL `read_file` tool calls against the fixture.
   */
  reads: string[];
  /** The `<finding>` blocks this shard reports once its reads are done. */
  answer: string;
}

/**
 * Build the `fetch` implementation that replays one scripted answer per focus
 * area.
 *
 * Dispatch is by the marker in the first user message (which `buildReviewPrompt`
 * fills with the focus area), NOT by call order, so the result is deterministic
 * regardless of how `runAgentsBounded`'s concurrency interleaves the shards.
 * An unrecognised caller is a loud error rather than a default answer: a shard
 * whose prompt lost its marker must fail the test, not silently receive another
 * shard's findings.
 */
export function replayTransport(shards: Record<string, ShardScript>) {
  const roundTrips = new Map<string, number>();
  return async (_url: string, init: { body: string }) => {
    const body = JSON.parse(init.body) as { messages: { content: unknown }[] };
    const firstUser = String(body.messages[0]?.content ?? '');
    const marker = Object.keys(shards).find((m) => firstUser.includes(m));
    if (!marker) {
      throw new Error(
        `replayTransport: no scripted shard matches this prompt. Markers: ${Object.keys(shards).join(', ')}`,
      );
    }
    const n = roundTrips.get(marker) ?? 0;
    roundTrips.set(marker, n + 1);
    const script = shards[marker]!;
    if (n < script.reads.length) {
      return apiToolUse('read_file', { path: script.reads[n] });
    }
    return apiText(script.answer);
  };
}

// ─── The persistence shape ───────────────────────────────────────────────────

/**
 * Present the scanner's in-memory findings the way the REST surface serves the
 * persisted rows, so `adaptLiveFindings` — the harness's live adapter — can
 * grade them with the same code path a real scan's findings take.
 *
 * Only `scanner` and `id` are added; `scan.queue.ts` supplies both at insert
 * time and nothing else about a `NormalizedFinding` changes on the way to the
 * findings table. Field names are the controller's camelCase serialization.
 */
export function toLiveRows(findings: readonly unknown[]): unknown[] {
  return findings.map((f, i) => {
    const n = f as Record<string, unknown>;
    return {
      id: `row-${i + 1}`,
      scanner: 'llm-vuln-scan',
      ruleId: n['ruleId'],
      severity: n['severity'],
      title: n['title'],
      description: n['description'],
      filePath: n['filePath'] ?? '',
      lineNumber: n['lineNumber'] ?? 0,
      metadata: n['metadata'],
    };
  });
}
