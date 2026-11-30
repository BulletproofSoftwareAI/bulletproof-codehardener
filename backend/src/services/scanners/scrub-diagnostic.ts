/**
 * ONE scrubber for every diagnostic string that leaves a scanner — `error`,
 * `skipHint`, evidence prose, and the log fields that carry a target URL.
 *
 * It exists because the same three rules kept being re-derived per call site,
 * and each re-derivation dropped one of them (gate (e) rounds 7-9):
 *
 *   1. DROP ARGV, do not redact it. Node builds an exec/execFile rejection's
 *      message as `Command failed: <cmd>\n<stderr>`, and `<cmd>` is where
 *      credentials actually live: zap.ts passes the DAST login value as
 *      `-config formhandler.fields.field(1).value="<password>"`, sqlmap.ts puts
 *      `--data="user=…&pass=…"` in a shell string. `redactSecrets` finds secrets
 *      by KEY-NAME shape and well-known TOKEN shape; an ordinary password behind
 *      the key `value` has neither, so it survives redaction verbatim (round 9,
 *      HIGH, reproduced). Dropping is the only treatment whose failure mode is
 *      "the operator reads the source" rather than "the credential ships".
 *      The argv is recoverable from the scanner's source; the command name
 *      already prefixes every message run-tool.ts builds.
 *   2. FAIL CLOSED ABOVE A BUDGET, never pre-slice. Redaction rules that need a
 *      closing delimiter (PEM `-----END …-----`, a closing quote, a heredoc
 *      terminator, the URI `@`) stop matching when a slice cuts that delimiter
 *      off, and a non-matching rule emits its input VERBATIM. A pre-slice
 *      therefore leaks the head of any secret whose close lies past it (round 9,
 *      MEDIUM, reproduced: a PEM whose END marker sat past 16 000 chars shipped
 *      its key body). Above {@link SANITIZE_LIMIT} the text is REPLACED by a
 *      marker naming its size — the same treatment, and the same budget, as
 *      `utils/logger.ts`'s `scrubString`.
 *   3. REDACT THE WHOLE STRING, THEN CUT, AND MARK THE CUT. Truncation is
 *      recorded, never silent — the invariant `types/index.ts` states for
 *      `filesReadLog`.
 *
 * Best-effort by construction: rule 3 inherits exactly the coverage of
 * `redactSecrets`. Rules 1 and 2 are what make the argv and oversize cases
 * independent of that coverage.
 */
import { redactSecrets } from './redact-secrets.js';

/**
 * The largest string this module will attempt to redact. Bounds redaction COST
 * (scanner `maxBuffer` runs to 50-100 MB of attacker-influenced output; measured
 * ~65 ms/MB benign and 2.2 s for 4.5 MB of unterminated key markers, synchronous
 * on the scan worker) without bounding redaction COVERAGE — anything larger is
 * dropped whole rather than redacted in part.
 */
export const SANITIZE_LIMIT = 64 * 1024;

/**
 * Global and unanchored: the phrase sits at position 0 of an exec `message` and
 * after an `Error: ` prefix in a `stack`. `[^\n]*` cannot cross a line, so it
 * consumes the command and stops before the `\n<stderr>` Node appends. An argv
 * ELEMENT that itself contains a newline would leave its tail behind; callers
 * that hold the raw exec message (run-tool.ts) use {@link dropExecMessage},
 * which has no such limit.
 */
export const ARGV_BEARING = /Command failed: [^\n]*/g;
export const ARGV_DROPPED = 'Command failed: [argv dropped — REQ-SB-SEC-028]';

/**
 * A URL's USERINFO — everything between `scheme://` and the LAST `@` before the
 * authority ends. Greedy on purpose: an unencoded `@` inside a password
 * (`user:p@ss@host`) must not leave `ss` behind, so the match backtracks to the
 * final `@` within the authority. ALL userinfo goes, not just `user:pass`:
 * `https://ghp_…@github.com` carries the credential as the USERNAME, a shape the
 * `redactSecrets` URI rule (which needs a `:`) leaves alone.
 */
const URL_USERINFO = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/?#]*@/gi;

/**
 * Strip URL userinfo from free text or a bare URL, leaving the host — which is
 * the diagnosis an operator needs — intact. For FINDING fields (`filePath`,
 * `metadata.pageUrl`, …) and log fields, where a full `redactSecrets` pass could
 * rewrite a legitimate value; passes non-strings through untouched.
 */
export function redactUrlUserinfo<T>(value: T): T {
  return (typeof value === 'string' ? value.replace(URL_USERINFO, '$1[REDACTED]@') : value) as T;
}

/** Rule 1 alone, for text that is about to be redacted by another path. */
export function dropArgv(text: string): string {
  return text.replace(ARGV_BEARING, ARGV_DROPPED);
}

/**
 * For the RAW message `execFileNoThrow` returns as `result.error`.
 *
 * When it is execFile's `Command failed: <cmd>\n<stderr>`, every byte after the
 * prefix is either argv or a copy of the stderr the caller reports separately,
 * so the whole message is replaced — including any argv element that contains
 * a newline, which {@link ARGV_BEARING} alone would leave half-behind. Any other
 * message (`spawn <cmd> ENOENT`, `stdout maxBuffer length exceeded`) is scrubbed.
 */
export function dropExecMessage(message: string, limit = 2000): string {
  if (message.startsWith('Command failed: ')) return ARGV_DROPPED;
  return scrubDiagnostic(message, limit);
}

/**
 * Rules 1-3: fail closed above the budget, drop argv, strip URL userinfo and
 * redact the whole string, then cap with a marker. Returns '' for '' so `a || b` fallbacks still work.
 */
export function scrubDiagnostic(text: string, limit = 2000): string {
  if (text.length > SANITIZE_LIMIT) {
    return `[DROPPED: ${text.length} chars exceeds the ${SANITIZE_LIMIT}-char sanitization budget]`;
  }
  const redacted = redactSecrets(redactUrlUserinfo(dropArgv(text)));
  return redacted.length > limit ? `${redacted.slice(0, limit)}…` : redacted;
}

/**
 * {@link scrubDiagnostic} for call sites that keep the END of tool output (the last
 * lines usually say why a run stopped): rules 1-3 over the whole string, then the
 * TAIL kept, the cut marked at its head.
 */
export function scrubDiagnosticTail(text: string, limit = 2000): string {
  const scrubbed = scrubDiagnostic(text, Number.POSITIVE_INFINITY);
  return scrubbed.length > limit ? `…${scrubbed.slice(-limit)}` : scrubbed;
}

/** Rules 1-2 and redaction, with no length cap: for one whole unit of raw output. */
function scrubRawText(text: string): string {
  if (text.length > SANITIZE_LIMIT) {
    return `[DROPPED: ${text.length} chars exceeds the ${SANITIZE_LIMIT}-char sanitization budget]`;
  }
  return redactSecrets(redactUrlUserinfo(dropArgv(text)));
}

/** Every string VALUE in a parsed JSON value scrubbed; keys and non-strings kept. */
function scrubJsonValue(value: unknown, changed: { any: boolean }): unknown {
  if (typeof value === 'string') {
    const scrubbed = scrubRawText(value);
    if (scrubbed !== value) changed.any = true;
    return scrubbed;
  }
  if (Array.isArray(value)) return value.map((v) => scrubJsonValue(v, changed));
  if (value !== null && typeof value === 'object') {
    // fromEntries defines own properties, so a `__proto__` key stays a key.
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, scrubJsonValue(v, changed)]));
  }
  return value;
}

/**
 * One JSON document with its string values scrubbed, or null when `text` is not
 * JSON. Byte for byte when nothing was redacted (the trivyReportForStorage rule),
 * so a clean report keeps its exact frame — the non-vacuity gate matches frames.
 */
function scrubJsonDocument(text: string): string | null {
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { return null; }
  const changed = { any: false };
  const scrubbed = scrubJsonValue(parsed, changed);
  return changed.any ? JSON.stringify(scrubbed) : text;
}

/**
 * Line-structured output: each line that is a JSON object or array (JSONL, as
 * nuclei writes) has its values scrubbed; each RUN of other lines is scrubbed as
 * one block, never line by line, so a multi-line secret (a PEM body) keeps the
 * delimiters its redaction rule needs.
 */
function scrubLines(text: string): string {
  const out: string[] = [];
  let block: string[] = [];
  const flush = () => {
    if (block.length > 0) out.push(scrubRawText(block.join('\n')));
    block = [];
  };
  for (const line of text.split('\n')) {
    const json = /^\s*[[{]/.test(line) ? scrubJsonDocument(line) : null;
    if (json === null) {
      block.push(line);
    } else {
      flush();
      out.push(json);
    }
  }
  flush();
  return out.join('\n');
}

/** trivy.ts and grype.ts join their per-target JSON reports with this. */
const RAW_OUTPUT_PART_SEPARATOR = '\n---\n';

function scrubRawPart(text: string): string {
  return scrubJsonDocument(text) ?? scrubLines(text);
}

/**
 * The scrubber for `ScannerResult.rawOutput` — the retained raw output the n8n
 * executor returns and `defectdojo/import.ts` uploads to DefectDojo's NATIVE
 * parsers (trivy, grype, gitleaks, zap, nuclei, …), which read it as JSON. Rules 1
 * (argv drop), URL userinfo and redaction, as {@link scrubDiagnostic}, but applied
 * so the STRUCTURE survives:
 *
 *  - a JSON document has its string VALUES scrubbed and is re-serialized only if
 *    one changed (keys are not scrubbed). Scrubbing the serialized text instead
 *    could let a rule consume a closing quote and leave invalid JSON;
 *  - `\n---\n`-joined reports are scrubbed part by part; JSONL line by line;
 *  - anything else is text, scrubbed in runs of non-JSON lines.
 *
 * Rule 2 holds per unit — one JSON string value, or one run of text lines: above
 * {@link SANITIZE_LIMIT} it is replaced by a size marker (in a JSON value, so the
 * document stays valid). There is no rule-3 cut: rawOutput is kept whole, and the
 * scanners that bound it already cut it themselves.
 */
export function scrubRawOutput(raw: string): string {
  if (raw === '') return raw;
  const whole = scrubJsonDocument(raw);
  if (whole !== null) return whole;
  return raw.split(RAW_OUTPUT_PART_SEPARATOR).map(scrubRawPart).join(RAW_OUTPUT_PART_SEPARATOR);
}
