import type { FindingCitationAnchor, FindingModelAnchors } from '../../types/index.js';

/**
 * REQ-SB-052 — THE ONE PLACE A STORED FINDING'S MODEL ANCHORS ARE READ BACK.
 *
 * THE DEFECT THIS CLOSES. Three surfaces render a finding — SARIF
 * (`sarif-generator.ts`), markdown (`markdown-generator.ts`) and the REST payload
 * the dashboard consumes (`findings.controller.ts`) — and all three led with
 * `description_simple`, which is NOT a summary of the finding. It is a canned
 * per-CWE paragraph: `translator/plain-language.ts:148-150` REPLACES the
 * analyzer's own text with `CWE_EXPLANATIONS[cweId]` whenever the CWE is mapped,
 * and every `llm-vuln-scan` finding gets a CWE from `CATEGORY_CWE`. So the model
 * could read five files, trace an auth bypass across a compose file and an
 * entrypoint script, and the operator was shown a paragraph about SQL injection
 * in general that would have been byte-identical for any other CWE-89 finding
 * from any other scan of any other repository.
 *
 * The second half of the defect was that the model's OTHER specifics had nowhere
 * to be read from. `sarif-generator.ts` read no finding metadata at all — a fact
 * already recorded at `llm-verifier.ts:501-505` — so `exploitScenario` and
 * `confidenceReason` were written to `findings.metadata` and never looked at
 * again by any report.
 *
 * WHY A SHARED READER AND NOT THREE LOCAL ONES. The row's acceptance is that the
 * same anchors render "in markdown, SARIF, and the dashboard". Three local
 * implementations are three chances for one surface to keep showing the canned
 * paragraph after the other two stop, and that is precisely the failure the row
 * exists to prevent. Emitters differ in SYNTAX (markdown escaping, SARIF
 * property bags, JSON for the dashboard); they must not differ in WHAT THE MODEL
 * SAID.
 *
 * ESCAPING IS DELIBERATELY NOT DONE HERE. This module returns raw stored text.
 * Each sink applies the escaping IT requires — `escapeMarkdownField`
 * (`markdown-generator.ts:34`) for markdown, `JSON.stringify` for SARIF (see the
 * note at `sarif-generator.ts:109-113`: markdown-escaping a JSON value corrupts
 * it while defending nothing), DOMPurify client-side for the dashboard. A single
 * pre-escaped return value would be wrong for at least two of the three.
 */

/** The label every surface uses when it shows the canned per-CWE paragraph. */
export const GENERIC_CWE_PROSE_LABEL =
  'Generic CWE description (boilerplate — not specific to this finding)';

/**
 * Bounds on what a single finding may contribute to a report.
 *
 * `findings.metadata` is JSONB written by the LLM stages, and while those stages
 * cap and redact every string they write (`capRedacted`, `MAX_FIELD_CHARS=2000`),
 * this reader must not depend on that for its own safety: it also reads rows
 * written by earlier builds and by any future producer. A chain of 10,000 links
 * would otherwise turn one finding into a denial of service against the report
 * generator and every consumer downstream of it.
 */
const MAX_CHAIN_LINKS = 24;
const MAX_DATAFLOW_STEPS = 24;
const MAX_EVIDENCE_ITEMS = 4;
const MAX_ANCHOR_TEXT = 2000;

/** The stored-row shape every caller already has in hand (snake_case, as selected). */
export interface StoredFindingRow {
  description?: string | null;
  description_simple?: string | null;
  title?: string | null;
  file_path?: string | null;
  line_number?: number | null;
  /** JSONB — an object from `pg`, or a string when a caller selected it as text. */
  metadata?: unknown;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : undefined;
    } catch {
      return undefined;
    }
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function text(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  return trimmed.slice(0, MAX_ANCHOR_TEXT);
}

/**
 * A2 — the citation chain, validated link by link.
 *
 * A link with no usable `file` is dropped rather than emitted with an empty URI:
 * SARIF's `artifactLocation.uri` on an empty string is worse than an absent
 * location, because a consumer resolves it against the run's base URI and points
 * the reader at the repository root.
 */
function readCitationChain(metadata: Record<string, unknown> | undefined): FindingCitationAnchor[] {
  const raw = metadata?.citationChain;
  if (!Array.isArray(raw)) return [];
  const out: FindingCitationAnchor[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (out.length >= MAX_CHAIN_LINKS) break;
    const record = asRecord(item);
    if (!record) continue;
    const file = text(record.file);
    if (!file) continue;
    const lineRaw = record.line;
    const line = typeof lineRaw === 'number' && Number.isInteger(lineRaw) && lineRaw > 0
      ? lineRaw
      : null;
    const key = `${file}:${line ?? '?'}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ file, line, contribution: text(record.contribution) });
  }
  return out;
}

function readStringList(value: unknown, max: number): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (out.length >= max) break;
    const s = text(item);
    if (s) out.push(s);
  }
  return out;
}

/**
 * Assemble the four model anchors from a stored finding row.
 *
 * NEVER THROWS and never invents. Every anchor is absent-by-default: a row whose
 * metadata carries none of them yields empty arrays and `hasModelAnchors:false`,
 * and every caller renders exactly what it rendered before. That is what makes
 * this safe to put on the path of all ~70 scanners rather than only the LLM
 * stages — a semgrep finding simply has one anchor (its own description), which
 * is one more than the canned CWE paragraph that used to displace it.
 */
export function readModelAnchors(row: StoredFindingRow): FindingModelAnchors {
  const metadata = asRecord(row.metadata);

  // A1. The analyzer's OWN words. For the LLM stages this is the model narrative;
  // for a deterministic scanner it is that scanner's rule description. Either way
  // it is finding-specific, which the canned paragraph is not.
  const narrative = text(row.description);

  // A2 + A3.
  const citationChain = readCitationChain(metadata);
  const dataflowSteps = readStringList(metadata?.dataflowSteps, MAX_DATAFLOW_STEPS);

  // A4. The concrete attack narrative, plus the confidence pass's reasoning when
  // one ran. Both are already `capRedacted` by their producer
  // (`llm-vuln-scan.ts` `toNormalizedFindings`); the cap here is belt-and-braces
  // for rows this reader did not write.
  const evidence: string[] = [];
  const exploitScenario = text(metadata?.exploitScenario);
  if (exploitScenario) evidence.push(exploitScenario);
  const confidenceReason = text(metadata?.confidenceReason);
  if (confidenceReason) evidence.push(confidenceReason);
  evidence.splice(MAX_EVIDENCE_ITEMS);

  // The canned paragraph is reported as generic ONLY when it genuinely is. When
  // the translator found no CWE mapping it returns the description unchanged
  // (`plain-language.ts:145`), and labelling the analyzer's own sentence
  // "boilerplate" would be a false statement about provenance.
  const simple = text(row.description_simple);
  const genericCweProse = simple && simple !== narrative ? simple : null;

  return {
    narrative,
    citationChain,
    dataflowSteps,
    evidence,
    genericCweProse,
    hasModelAnchors:
      narrative !== null
      || citationChain.length > 0
      || dataflowSteps.length > 0
      || evidence.length > 0,
  };
}

/** Render one chain link as `path:line`, or bare `path` when the model gave no line. */
export function formatAnchorLocation(anchor: FindingCitationAnchor): string {
  return anchor.line === null ? anchor.file : `${anchor.file}:${anchor.line}`;
}
