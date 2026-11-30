/**
 * Adapters: turn the two real sources of findings into one normalized shape.
 *
 * The assertion modules are pure and source-agnostic. Everything that knows
 * about JSON layouts, camelCase-vs-snake_case, severity casing and where the
 * category actually lives is confined HERE, so that a change in the product's
 * wire format cannot quietly change what §6.2 means.
 *
 * ── SOURCE 1: the recorded A/B artifacts ────────────────────────────────────
 * `reports/llm-scan-ab/{shipped,fixed}.json`, produced by the (since-deleted)
 * `scripts/llm-scan-local.py` runner. BRD §6.1 names them as the recorded
 * pre-fix baseline and the recorded target behaviour. Their finding shape is
 * flat snake/lower-case-free: `{id,file,line,category,severity,title,
 * description,exploit_scenario,recommendation,confidence}` with UPPERCASE
 * severities. They carry NO structured citation chain — prose is all there is,
 * which is exactly why REQ-SB-052 exists.
 *
 * ── SOURCE 2: a live scan ───────────────────────────────────────────────────
 * `GET /api/v1/scans/:id/findings?status=all`. Different in five ways that each
 * silently break a naive assertion, all handled below:
 *   1. severity is LOWERCASE (`chk_findings_severity` allows only lowercase).
 *   2. there is no `category` field — it is encoded in `ruleId` as
 *      `LLM-VS-<category>` (llm-vuln-scan.ts:1258).
 *   3. the exploit scenario is `metadata.exploitScenario` (camelCase), not
 *      `exploit_scenario`.
 *   4. `filePath` is coalesced to `''` and `lineNumber` to `0` when absent, so
 *      "absent" arrives as a falsy value rather than null.
 *   5. `metadata.citationChain` is OMITTED when empty rather than serialized as
 *      `[]` — deliberate, so "model cited nothing" and "extractor found nothing"
 *      stay distinguishable. That distinction is preserved here.
 */

import { normalizeSeverity, type ProofFinding, type ProofFindingSet } from './types.js';

// ────────────────────────────────────────────────────────────────────────────
// Source 1 — recorded A/B artifacts
// ────────────────────────────────────────────────────────────────────────────

interface RecordedAbFinding {
  id?: unknown;
  file?: unknown;
  line?: unknown;
  category?: unknown;
  severity?: unknown;
  title?: unknown;
  description?: unknown;
  exploit_scenario?: unknown;
}

interface RecordedAbDocument {
  repo?: unknown;
  prompt_mode?: unknown;
  finding_count?: unknown;
  severity_counts?: unknown;
  findings?: unknown;
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v);
}

function numOrNull(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^\d+$/.test(v)) return Number(v);
  return null;
}

/**
 * Normalize a recorded A/B artifact.
 *
 * `finding_count` is cross-checked against `findings.length` and a mismatch
 * THROWS: an artifact whose own header disagrees with its body is not a
 * trustworthy baseline, and silently preferring one over the other would decide
 * the negative control by accident.
 */
export function adaptRecordedAb(doc: unknown, sourceLabel: string): ProofFindingSet {
  if (typeof doc !== 'object' || doc === null) {
    throw new Error(`${sourceLabel}: expected a JSON object, got ${typeof doc}`);
  }
  const d = doc as RecordedAbDocument;
  if (!Array.isArray(d.findings)) {
    throw new Error(`${sourceLabel}: missing or non-array \`findings\``);
  }

  const declared = numOrNull(d.finding_count);
  if (declared !== null && declared !== d.findings.length) {
    throw new Error(
      `${sourceLabel}: artifact is internally inconsistent — header declares finding_count=${declared} ` +
        `but findings[] has ${d.findings.length} entries. Refusing to guess which is authoritative.`
    );
  }

  const mode = str(d.prompt_mode);
  const arm: ProofFindingSet['arm'] = mode === 'shipped' ? 'shipped' : mode === 'fixed' ? 'fixed' : 'unknown';

  const findings: ProofFinding[] = d.findings.map((raw, i) => {
    const f = raw as RecordedAbFinding;
    return {
      id: str(f.id) || `#${i}`,
      file: str(f.file) || null,
      line: numOrNull(f.line),
      category: str(f.category) || null,
      severity: normalizeSeverity(f.severity),
      title: str(f.title),
      description: str(f.description),
      exploitScenario: str(f.exploit_scenario),
      // Deliberately `undefined`, not `[]`: this SOURCE has no structured chain
      // field at all, which is not the same as a product that emitted an empty
      // one. `must-find.ts` falls back to prose matching on `undefined`.
      structuredCitations: undefined,
      raw,
    };
  });

  return { sourceLabel, sourceKind: 'recorded-ab-artifact', arm, findings };
}

// ────────────────────────────────────────────────────────────────────────────
// Source 2 — a live scan
// ────────────────────────────────────────────────────────────────────────────

interface LiveFinding {
  id?: unknown;
  severity?: unknown;
  title?: unknown;
  description?: unknown;
  filePath?: unknown;
  lineNumber?: unknown;
  scanner?: unknown;
  ruleId?: unknown;
  metadata?: unknown;
}

/** `LLM-VS-auth-bypass` -> `auth-bypass`. Any other ruleId shape -> null. */
export function categoryFromRuleId(ruleId: unknown): string | null {
  const s = str(ruleId);
  const m = /^LLM-VS-(.+)$/.exec(s);
  return m ? m[1]! : null;
}

/**
 * Strip the scan-target prefix a live finding's path may carry, so it compares
 * against the repo-relative paths §6.2 names.
 *
 * Conservative by construction: it removes only a known container scan root, and
 * never guesses at an arbitrary prefix — a wrong strip would make a finding
 * appear to be on `src/config.ts` when it is not.
 */
export function repoRelative(path: string): string {
  const p = path.replace(/\\/g, '/');
  for (const root of ['/scan-target/', '/scan-target', '/host-code/']) {
    if (p.startsWith(root)) {
      // A KNOWN root was stripped, so any residual leading slash is part of the
      // boundary, not part of the path.
      return p.slice(root.length).replace(/^\/+/, '').replace(/^\.\//, '');
    }
  }
  // No known root matched. Return the path UNCHANGED, absolute leading slash and
  // all. Stripping it here would turn `/somewhere/else/src/config.ts` into
  // `somewhere/else/src/config.ts`, which is not repo-relative but LOOKS it —
  // and a §6.2 anchor comparison would then be made against a path this function
  // invented. An unrecognized absolute path must stay unrecognizable.
  return p.replace(/^\.\//, '');
}

/**
 * Normalize the findings served by `GET /api/v1/scans/:id/findings`.
 *
 * `scannerFilter` restricts to one scanner (the proof asserts about
 * `llm-vuln-scan`). Pass `null` to keep every finding.
 */
export function adaptLiveFindings(
  rows: unknown,
  sourceLabel: string,
  scannerFilter: string | null = 'llm-vuln-scan'
): ProofFindingSet {
  if (!Array.isArray(rows)) {
    throw new Error(`${sourceLabel}: expected an array of findings, got ${typeof rows}`);
  }

  const findings: ProofFinding[] = [];
  for (const raw of rows) {
    const f = raw as LiveFinding;
    const scanner = str(f.scanner);
    if (scannerFilter !== null && scanner !== scannerFilter) continue;

    const meta = (typeof f.metadata === 'object' && f.metadata !== null
      ? (f.metadata as Record<string, unknown>)
      : {}) as Record<string, unknown>;

    // REQ-SB-052 structured chain. OMITTED when empty by the producer, so its
    // absence is preserved as `undefined` rather than manufactured as `[]`.
    let structuredCitations: ProofFinding['structuredCitations'];
    const chain = meta['citationChain'];
    if (Array.isArray(chain)) {
      structuredCitations = chain.flatMap((c) => {
        const anchor = c as { file?: unknown; line?: unknown; contribution?: unknown };
        const file = repoRelative(str(anchor.file));
        const line = numOrNull(anchor.line);
        if (!file || line === null) return [];
        return [{ path: file, lineStart: line, lineEnd: line, matchedText: `${file}:${line}` }];
      });
    }

    const rawPath = str(f.filePath);
    findings.push({
      id: str(f.id) || `live#${findings.length}`,
      // `filePath` is coalesced to '' by the controller, so '' means absent.
      file: rawPath === '' ? null : repoRelative(rawPath),
      // `lineNumber` is coalesced to 0, so 0 means absent — NOT line zero.
      line: numOrNull(f.lineNumber) === 0 ? null : numOrNull(f.lineNumber),
      category: categoryFromRuleId(f.ruleId),
      severity: normalizeSeverity(f.severity),
      title: str(f.title),
      description: str(f.description),
      exploitScenario: str(meta['exploitScenario']),
      structuredCitations,
      scanner,
      raw,
    });
  }

  return { sourceLabel, sourceKind: 'live-scan', arm: 'fixed', findings };
}
