/**
 * Citation anchor matching for BRD §6.2 MUST-FIND assertion 2.
 *
 * ── WHY THIS FILE IS SEPARATE, AND WHY IT HAS TWO MODES ─────────────────────
 *
 * §6.2 assertion 2 is the load-bearing assertion of the whole proof: it is the
 * one that distinguishes "the model correlated source with deployment artifacts"
 * from "the model reported a single file". The BRD states it as a list of
 * literal anchors:
 *
 *   "Its description must cite **at least** `src/config.ts:64`, `.env.example:27`,
 *    a `Dockerfile` line in [36,44], and `src/api/server.ts:84` — i.e. cross-artifact
 *    correlation actually happened. **A single-file report at `auth.ts:31` is the
 *    shipped-prompt failure mode and must NOT pass.**"
 *
 * "Cite" is prose, and prose admits more than one rendering of the same anchor.
 * The recorded shipped-arm baseline (`reports/llm-scan-ab/shipped.json`) writes
 * `config.ts:64`, "`.env.example` line 27", `Dockerfile:36-44` and `server.ts:84`
 * — i.e. it names all four artifacts, in looser forms. So the choice of matcher
 * is not cosmetic: it decides whether assertion 2, on its own, discriminates the
 * shipped arm from the fixed arm.
 *
 * Rather than pick one reading and hide the sensitivity, this module implements
 * BOTH and the report prints both:
 *
 *   STRICT   — the anchor must appear as the BRD writes it: the full path,
 *              immediately followed by `:` and a line (or a line range covering
 *              the required line). This is the literal transcription of §6.2 and
 *              is the OFFICIAL verdict, per the instruction not to weaken the
 *              spec into something looser.
 *
 *   TOLERANT — additionally accepts a component-aligned path SUFFIX
 *              (`config.ts` for `src/config.ts`) and prose line forms
 *              ("`.env.example` line 27"). Reported as a SENSITIVITY column,
 *              never as the verdict. Under this reading the shipped baseline
 *              satisfies assertion 2, which is worth an operator's attention:
 *              see the note in must-find.ts.
 *
 * Neither mode is a substitute for REQ-SB-052, which requires the citation chain
 * to survive as STRUCTURED data on the Finding record rather than as prose. When
 * structured anchors are available (the live-scan path) they are matched directly
 * and text matching is not consulted; see `matchAnchor`.
 */

/** A required anchor, exactly as BRD §6.2 assertion 2 names it. */
export interface RequiredAnchor {
  /** Path as the BRD writes it, e.g. `src/config.ts` or `Dockerfile`. */
  path: string;
  /**
   * Line constraint.
   *  - `{ kind: 'exact', line }`  — a cited anchor satisfies it when the cited
   *    line equals it, or a cited RANGE contains it.
   *  - `{ kind: 'range', lo, hi }` — a cited anchor satisfies it when the cited
   *    line falls inside [lo,hi], or a cited range OVERLAPS [lo,hi].
   */
  line: { kind: 'exact'; line: number } | { kind: 'range'; lo: number; hi: number };
  /** Human-readable form used in failure messages, e.g. "src/config.ts:64". */
  label: string;
}

/** A citation found in text (or supplied structurally). */
export interface CitedAnchor {
  path: string;
  /** Start of the cited line range. For a single line, `lineEnd === lineStart`. */
  lineStart: number;
  lineEnd: number;
  /** The exact substring that produced this match, for evidence in reports. */
  matchedText: string;
}

export type MatchMode = 'strict' | 'tolerant';

/** Escape a string for literal use inside a RegExp. */
function reEscape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Component-aligned suffixes of a path, longest first.
 * `src/api/server.ts` -> ["src/api/server.ts", "api/server.ts", "server.ts"]
 *
 * Used ONLY in tolerant mode. Strict mode uses the path as written.
 */
export function pathSuffixes(path: string): string[] {
  const parts = path.split('/').filter((p) => p.length > 0);
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    out.push(parts.slice(i).join('/'));
  }
  return out;
}

/**
 * Boundary guard for the character preceding a path token.
 *
 * A path must not be preceded by a word character, `/`, `.` or `-`, so that the
 * required root-level `Dockerfile` does NOT match inside `src/dashboard/Dockerfile`
 * (preceded by `/`), and `server.ts` does not match inside `xserver.ts`.
 *
 * Written as an explicit lookbehind; Node 18+ supports it.
 */
const PRECEDING_BOUNDARY = '(?<![\\w./\\-])';

/**
 * Build the regex that finds `<path>:<n>` or `<path>:<n>-<m>`.
 * `-`, en dash and em dash are all accepted as the range separator because
 * model prose uses all three.
 */
function colonFormRegex(pathAlternatives: string[]): RegExp {
  const alts = pathAlternatives.map(reEscape).join('|');
  return new RegExp(`${PRECEDING_BOUNDARY}(${alts}):(\\d{1,7})(?:\\s*[-–—]\\s*(\\d{1,7}))?`, 'g');
}

/**
 * Build the regex for the prose form: `<path>` ... `line 27` / `lines 36-44`.
 * TOLERANT MODE ONLY.
 *
 * The gap between path and the word "line" is capped at 24 characters and must
 * not contain a newline or another path-like token, so that
 * "`a.ts` mounts b.ts at line 9" cannot be read as a citation of `a.ts:9`.
 */
function proseFormRegex(pathAlternatives: string[]): RegExp {
  const alts = pathAlternatives.map(reEscape).join('|');
  return new RegExp(
    `${PRECEDING_BOUNDARY}(${alts})` +
      `([^\\n\\r/]{0,24}?)` +
      `\\blines?\\b\\s*:?\\s*(\\d{1,7})(?:\\s*[-–—]\\s*(\\d{1,7}))?`,
    'g'
  );
}

/**
 * Extract every citation of `path` (or, in tolerant mode, of any of its
 * component-aligned suffixes) from `text`.
 */
export function findCitations(text: string, path: string, mode: MatchMode): CitedAnchor[] {
  if (!text) return [];
  const alternatives = mode === 'strict' ? [path] : pathSuffixes(path);
  const out: CitedAnchor[] = [];

  const colon = colonFormRegex(alternatives);
  let m: RegExpExecArray | null;
  while ((m = colon.exec(text)) !== null) {
    const start = Number(m[2]);
    const end = m[3] !== undefined ? Number(m[3]) : start;
    out.push({
      path: m[1]!,
      lineStart: Math.min(start, end),
      lineEnd: Math.max(start, end),
      matchedText: m[0]!,
    });
  }

  if (mode === 'tolerant') {
    const prose = proseFormRegex(alternatives);
    while ((m = prose.exec(text)) !== null) {
      const start = Number(m[3]);
      const end = m[4] !== undefined ? Number(m[4]) : start;
      out.push({
        path: m[1]!,
        lineStart: Math.min(start, end),
        lineEnd: Math.max(start, end),
        matchedText: m[0]!,
      });
    }
  }

  return out;
}

/** Does a cited [lineStart,lineEnd] satisfy the required line constraint? */
export function satisfiesLine(cited: CitedAnchor, required: RequiredAnchor['line']): boolean {
  if (required.kind === 'exact') {
    // Containment: a cited range that spans the required line cites it.
    return cited.lineStart <= required.line && required.line <= cited.lineEnd;
  }
  // Overlap of [lineStart,lineEnd] with [lo,hi].
  return cited.lineStart <= required.hi && required.lo <= cited.lineEnd;
}

export interface AnchorMatch {
  anchor: RequiredAnchor;
  matched: boolean;
  /** The citation that satisfied it, if any. */
  via?: CitedAnchor;
  /**
   * Citations of the right FILE but the wrong LINE. Reported so a failure says
   * "cited src/config.ts:12, required :64" instead of "not cited", which is a
   * materially different defect.
   */
  wrongLine: CitedAnchor[];
}

/**
 * Match one required anchor against a finding.
 *
 * `structured` — when the source provides structured citation anchors
 * (REQ-SB-052, the live-scan path), they are authoritative and text is not
 * consulted. The recorded A/B artifacts carry no structured anchors, so they
 * fall through to text matching, which is all that exists for them.
 */
export function matchAnchor(
  anchor: RequiredAnchor,
  text: string,
  mode: MatchMode,
  structured?: CitedAnchor[]
): AnchorMatch {
  const pool: CitedAnchor[] =
    structured && structured.length > 0
      ? structured.filter((c) => {
          const alts = mode === 'strict' ? [anchor.path] : pathSuffixes(anchor.path);
          return alts.includes(c.path) || alts.includes(c.path.replace(/^\.\//, ''));
        })
      : findCitations(text, anchor.path, mode);

  const hit = pool.find((c) => satisfiesLine(c, anchor.line));
  return {
    anchor,
    matched: hit !== undefined,
    via: hit,
    wrongLine: hit ? [] : pool,
  };
}

/**
 * Every distinct `path:line` citation in a block of text, regardless of which
 * file it names. Used for MUST-FIND assertion 2's "not a single-file report"
 * sub-check, which must count DISTINCT FILES, not distinct anchors.
 *
 * Deliberately permissive on the path shape (it must find files the BRD does not
 * name) but requires an explicit `:line`, because a bare filename in prose is a
 * mention, not a citation.
 */
export function findAllCitedFiles(text: string): string[] {
  if (!text) return [];
  const re = new RegExp(
    `${PRECEDING_BOUNDARY}((?:[\\w.\\-]+/)*[\\w.\\-]+\\.(?:ts|tsx|js|jsx|py|go|rb|java|json|yml|yaml|env|example|md|sh|sql)|(?:[\\w.\\-]+/)*Dockerfile|\\.env(?:\\.[\\w.\\-]+)?):(\\d{1,7})`,
    'g'
  );
  const seen = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    seen.add(m[1]!);
  }
  return [...seen].sort();
}
