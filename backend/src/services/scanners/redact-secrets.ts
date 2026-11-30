/**
 * Secret redaction (spec §11 R3; REQ-SB-SEC-045, REQ-SB-SEC-046) — LEAF MODULE.
 *
 * ── WHY THIS IS ITS OWN FILE, AND WHY IT MUST STAY A LEAF ────────────────────
 * These rules lived in `llm-agent.ts` until REQ-SB-SEC-028's log limb came due.
 * `llm-agent.ts` imports `./claude-bridge-client.js` (the host-CLI transport), so
 * the transport could not import `redactSecrets` back without closing a cycle —
 * and the transport is exactly where host-side stderr reaches a log line
 * (`claude-bridge-client.ts`, `log.warn(… body.error …)`). The requirement names
 * stderr in its first clause, so "cannot import it" meant "cannot comply".
 *
 * Hence: this module imports NOTHING. Not `env`, not the logger, not another
 * service module. Every consumer — the agent loop, the transport, the stages, the
 * consent gate, the report generators — sits above it, so no import it could
 * acquire is free of a cycle risk. Adding an import here is how the cycle comes
 * back, and with it the argument for leaving a leak unfixed.
 *
 * ── REQ-SB-SEC-028 TIER-C RAISED THE STAKES ON THAT RULE ─────────────────────
 * `utils/logger.ts` now imports `redactSecrets` for its `error`/`err` pino
 * serializer — the single chokepoint that stops ~80 scanner catch blocks from
 * writing `promisify(exec)` stdout/stderr/argv to the log. The logger is the
 * LOWEST layer in this codebase: essentially every module imports it.
 *
 * So `import { logger } from '../../utils/logger.js'` here is no longer merely
 * "a cycle risk" — it is an IMMEDIATE two-node cycle (logger → redact-secrets →
 * logger) at the one place a cycle cannot be tolerated, because a half-initialized
 * logger module means the serializer is `undefined` at pino-construction time and
 * the redaction silently does not happen. Failure mode: no crash, no test failure,
 * just the leak back. If this module ever needs to report something, it must
 * return it to its caller, not log it.
 *
 * The contents below were moved from `llm-agent.ts:240-1223` BYTE-FOR-BYTE. No
 * rule, threshold, regex or ordering changed in the move; `llm-agent.test.ts`
 * exercises them unchanged through the re-export `llm-agent.ts` still provides.
 */

// ─── Secret redaction (spec §11 R3; REQ-SB-SEC-045, REQ-SB-SEC-046) ──────────

/**
 * A rule is EITHER a regex+replacement, OR a whole-input function.
 *
 * REQ-SB-SEC-063 (CISO C-3a): the multi-line rules cannot be expressed as a regex
 * rule at all. `String.replace` cannot consume past its own match, and the
 * fail-closed design must scan forward to a block's real terminator, which may lie
 * arbitrarily far ahead. The `fn` variant exists for exactly that, and keeps the
 * rule IN ITS ORDERED POSITION (CISO C-6) — the multi-line pass must still run
 * after the shape rules (so a PEM block inside a YAML scalar is caught by the PEM
 * rule with its exact boundaries) and before the single-line assignment rules (so a
 * `|` block indicator is never mistaken for a six-character unquoted value).
 */
type RedactionRule =
  | {
      regex: RegExp;
      /** Builds the replacement, preserving any leading capture group (e.g. the assignment prefix). */
      replace: (match: string, ...groups: string[]) => string;
    }
  | {
      /** Whole-input transform, applied in position. Must be idempotent. */
      fn: (input: string) => string;
    };

const REDACTED = '[REDACTED]';

/**
 * REQ-SB-SEC-050 (R2-H5 / R2-K2). SIGNALS emitted in place of a value whose shape
 * says "this names a secret's source" rather than "this is a secret". They replace
 * the old mechanism, which ECHOED the attacker-supplied value back into the prompt
 * (`DB_PASSWORD=<aB3kx9QmZr7Xy>` and `DB_PASSWORD=$aB3kx9QmZr7` both survived
 * byte-identical). A signal carries no material that is not already visible in the
 * key, so objective-2's "which secret is configured here" reasoning survives while
 * the smuggling channel closes.
 */
const REDACTED_PLACEHOLDER = '[REDACTED:PLACEHOLDER]';
const ENV_REF = '[ENV_REF]';

/**
 * REQ-SB-SEC-047 (R2-C1). EVERY marker shape redactSecrets can emit. The anchored
 * idempotence test in {@link redactedValueOrNull} strips these and judges the
 * residue, so ADDING A NEW MARKER SHAPE WITHOUT ADDING IT HERE BREAKS IDEMPOTENCE.
 * Bounded and alternation-only: no quantified group, no overlap between branches.
 *
 * The complete emitted set is `[REDACTED]`, `[REDACTED:PLACEHOLDER]`, `[ENV_REF]`
 * and `[ENV_REF:NAME]` where NAME is the literal referenced name — no emitted
 * marker ever contains angle brackets (that shape is a PLACEHOLDER input, not a
 * marker), which is why this pattern must not be "fixed" to accept them.
 */
const EMITTED_MARKER_RE =
  /\[REDACTED(?::PLACEHOLDER)?\]|\[ENV_REF(?::[A-Za-z0-9_]{1,64})?\]/g;

/**
 * REQ-SB-SEC-045 (CISO finding I-01). Key-name tokens that mark the value beside
 * them as credential material.
 *
 * These are matched as a SUBSTRING of a bounded key identifier, not `\b`-anchored.
 * The pre-remediation rule used `\b(api[_-]?key|secret|password|token)\b`, and `_`
 * is a word character, so `\bpassword\b` could not match inside `DB_PASSWORD` and
 * `\bsecret\b` could not match inside `JWT_SECRET` — every `.env`-shaped line in
 * CISO's measured probe survived byte-identically. Affix matching is what fixes that.
 */
const SECRET_KEY_TOKENS = [
  'secrets?',
  'passwords?',
  'passwd',
  'pwd',
  'passphrase',
  'api[_-]?keys?',
  'tokens?',
  'credentials?',
  'auth',
  'bearer',
  'private[_-]?keys?',
  'access[_-]?keys?',
  'secret[_-]?keys?',
  'client[_-]?secrets?',
  'signing[_-]?keys?',
  'webhook[_-]?secrets?',
  'sessions?',
  'cookies?',
  'salt',
  'dsn',
  'connection[_-]?strings?',
].join('|');

/** Bound on key text either side of a secret-ish token (ReDoS: no unbounded quantifier). */
const MAX_KEY_AFFIX = 40;
/** Shortest value treated as credential material. Below this, `AUTH_MODE=jwt` stays readable. */
const MIN_VALUE_CHARS = 6;

const KEY_CHAR = '[A-Za-z0-9_.\\-]';

/**
 * REQ-SB-SEC-048 (R2-H1). Bare `key`/`pass`-class tokens. These CANNOT go in
 * {@link SECRET_KEY_TOKENS}: that list is substring-matched, so `keys?` there would
 * hit MONKEY / KEYBOARD / KEYSPACE / HOTKEY / MONKEYPATCH and `pass` would hit
 * PASSENGER / PASSTHROUGH — a large, unacceptable over-redaction of ordinary
 * configuration. Matched here as a whole delimiter-separated word instead:
 * delimiters are `_`, `-`, `.`, plus key start and key end.
 *
 * `pwd` stays in SECRET_KEY_TOKENS and is deliberately NOT moved here (surgical
 * scope).
 *
 * ReDoS: fixed-width lookarounds are O(1) per position and cannot backtrack. The
 * alternation is NOT enclosed in a quantifier, so overlap between this class and
 * SECRET_KEY_TOKENS (e.g. `api_key` matching both) is linear, not exponential.
 * Lookbehind is a V8 runtime feature and these patterns are built via
 * `new RegExp(string)`, so no tsconfig lib/target change is required (target is
 * already ES2022).
 */
const SECRET_KEY_WORD_TOKENS = ['keys?', 'pass'].join('|');
const SECRET_KEY_WORD = `(?<![A-Za-z0-9])(?:${SECRET_KEY_WORD_TOKENS})(?![A-Za-z0-9])`;

const SECRET_KEY =
  `${KEY_CHAR}{0,${MAX_KEY_AFFIX}}(?:${SECRET_KEY_TOKENS}|${SECRET_KEY_WORD})${KEY_CHAR}{0,${MAX_KEY_AFFIX}}`;

/**
 * A secret-ish key followed by an assignment operator, captured as ONE group so the
 * replacement can put it back verbatim — the key stays visible, only the value is
 * redacted (REQ-SB-SEC-045; also what makes WS4's "insecure shipped default"
 * reasoning still possible).
 *
 * Covers `KEY=v`, `KEY: v`, `"KEY": v`, `export KEY=v`, Dockerfile `ENV KEY=v`
 * and `'KEY' => v`.
 * Whitespace classes are `[ \t]` and never `\s`, so a match can never span a
 * newline and swallow the following line.
 *
 * REQ-SB-SEC-061 (R2A-1) — the operator is `(?:=>|[:=])`, and the two-character
 * form MUST come first. Reversed, `[:=]` consumes the `=` and the surviving `>`
 * blocks every value rule: `[ \t]*` cannot eat it, the quoted rule demands a quote
 * and finds `>`, and the unquoted rule gets one character against MIN_VALUE_CHARS.
 * That is precisely how `'password' => 'secret'` leaked byte-identical while the
 * `password = 'secret'` control redacted. The fat-arrow shape is the default in PHP
 * arrays, Ruby hashes, Perl and fat-arrow JS config builders — i.e. exactly the
 * config files most likely to hold credentials.
 * Deliberately NOT widened to a class such as `[:=>]+`: that would match `>>` and
 * `=<`, and an unbounded quantifier violates §6.1. A bounded alternation of two
 * literals with no quantifier cannot introduce backtracking amplification
 * (REQ-SB-SEC-068).
 */
const ASSIGN_PREFIX =
  `(\\b(?:export[ \\t]+|ENV[ \\t]+)?${SECRET_KEY}['"\`]?[ \\t]*(?:=>|[:=])[ \\t]*)`;

/**
 * Values that are NOT credential material and must stay visible. Redacting these
 * would blind the reviewer to the configuration it is being asked to reason about:
 *
 *  - booleans / bounded numbers / empty-ish sentinels (`AUTH_REQUIRED=true`,
 *    `SESSION_TTL=3600000`);
 *  - auth *scheme* words (`Authorization: Bearer …` — the token itself is already
 *    redacted by the Bearer rule; redacting the word `Bearer` too adds nothing);
 *  - well-known placeholders and shipped defaults (`changeme`, `postgres`,
 *    `xxxxxx`). Hiding these would suppress the `insecure-default` finding class
 *    that this workflow's objective 2 exists to restore — and a publicly-documented
 *    default is not a leaked credential. This FIXED-LITERAL list is `^…$`-anchored
 *    against fixed strings, so it cannot smuggle a secret; it is what carries
 *    objective-2 visibility after REQ-SB-SEC-050.
 *
 * REQ-SB-SEC-050 (R2-H5 / R2-K2) — MECHANISM CHANGE, and why this comment no longer
 * documents interpolations. It previously listed `${DB_PASSWORD}`, `$DB_PASSWORD`,
 * `%PWD%`, `{{ secret }}`, `process.env.X` and `<your-key-here>` as values that
 * "must stay visible", and gave the objective-2 rationale for exactly the five
 * alternatives now DELETED. Those alternatives constrained the *shape* of a value
 * but nothing about its *content*, so they were attacker-choosable: `DB_PASSWORD=
 * <aB3kx9QmZr7Xy>`, `=$aB3kx9QmZr7`, `=%aB3kx9QmZr7%` and
 * `=process.env.NOT_REALLY_AN_ENV_REF` all survived byte-identical (measured).
 * Those shapes are now recognised in {@link redactedValueOrNull} and replaced by a
 * SIGNAL (`[REDACTED:PLACEHOLDER]`, `[ENV_REF]`, `[ENV_REF:NAME]`) that carries no
 * attacker-supplied content — the reviewer still learns "this names an env
 * reference", which is the objective-2 fact, without the echo channel.
 *
 * The numeric alternative is bounded to 9 integer digits: that covers every
 * configuration scalar named above — ports (≤5), millisecond TTLs and timeouts
 * (999,999,999 ms ≈ 11.5 days, so `SESSION_TTL=3600000` and `86400000` both stay
 * readable), retry counts, byte sizes to ~1 GB — while rejecting the measured
 * 12-digit PoC `847293028374`. Residual, disclosed: a numeric secret of ≤9 digits
 * (≤ ~30 bits) remains visible.
 *
 * Every alternative is anchored and bounded; there is no nested quantifier.
 */
const NON_CREDENTIAL_VALUE = new RegExp(
  '^(?:' +
    // booleans, sentinels, bounded plain numbers
    'true|false|null|nil|none|undefined|empty|yes|no|on|off|localhost|' +
    '\\d{1,9}(?:\\.\\d{1,6})?|' +
    // auth scheme words
    'bearer|basic|digest|negotiate|oauth|oauth2|jwt|hmac|' +
    // well-known placeholders and shipped defaults (fixed literals only)
    'change[_-]?me|change[_-]?this|changeit|placeholder|example|examples|dummy|' +
    'sample|todo|tbd|unset|notset|redacted|password|passwd|secret|admin|root|' +
    'postgres|mysql|mariadb|mongo|redis|guest|test|testing|default|' +
    // bounded runs of a SINGLE repeated character — zero entropy, cannot carry material
    'x{4,64}|\\*{4,64}|\\.{3,64}' +
  ')$',
  'i',
);

/**
 * REQ-SB-SEC-050 (§7.4). Placeholder shapes that previously echoed their content.
 * Anchored, bounded, no nested quantifier.
 */
const PLACEHOLDER_VALUE = /^(?:<[^<>]{0,64}>|\{\{[^{}]{0,64}\}\})$/;

/**
 * REQ-SB-SEC-050 (§7.4). Environment-reference shapes. Exactly one of the four
 * capture groups is populated with the referenced NAME; the name is echoed back
 * ONLY when it normalizes equal to the assignment's own key (see
 * {@link signalForValue}), so the signal can never carry material that is not
 * already visible in the key. Anchored, bounded, no nested quantifier.
 *
 * REQ-SB-SEC-067 / CX-1 (2): that "can never carry" claim was FALSE until
 * REQ-SB-SEC-066 landed — the equality test normalizes, but the emitted string was
 * the RAW match, so the reference's case pattern (`$dB_pAsSwOrD`) rode out in a
 * signal the key could not account for. It is true now, and true only because
 * {@link signalForValue} emits `normalizeKeyName(name)` rather than `name`.
 */
const ENV_REF_VALUE = new RegExp(
  '^(?:' +
    '\\$\\{([A-Za-z_][A-Za-z0-9_]{0,63})\\}|' +
    '\\$([A-Za-z_][A-Za-z0-9_]{0,63})|' +
    '%([A-Za-z0-9_]{1,64})%|' +
    '(?:process\\.env|import\\.meta\\.env|os\\.environ|env|ENV)\\.([A-Za-z0-9_]{1,64})' +
  ')$',
  'i',
);

/** §7.4: `normalize(s) = s.toUpperCase().replace(/[-.]/g, '_')`. */
function normalizeKeyName(s: string): string {
  return s.toUpperCase().replace(/[-.]/g, '_');
}

/**
 * REQ-SB-SEC-050 (§7.5). Recover the bare key name from an {@link ASSIGN_PREFIX}
 * capture: strip a leading `export `/`ENV ` keyword, a leading quote, and the
 * trailing quote/whitespace/separator. Bounded character classes only — no
 * unbounded quantifier.
 */
function keyNameOfPrefix(prefix: string): string {
  return prefix
    .replace(/^(?:export|ENV)[ \t]{1,40}/i, '')
    .replace(/^['"`]/, '')
    // REQ-SB-SEC-061: must mirror ASSIGN_PREFIX's operator alternation, `=>` first.
    // Without this the fat-arrow prefix `'password' => ` strips only as far as the
    // `=`, leaving `'password' >` (the `[ \t]{0,40}$` tail cannot consume `> `), and
    // every downstream key comparison — signalForValue's ENV_REF equality in
    // particular — silently compares against a malformed name.
    .replace(/['"`]?[ \t]{0,40}(?:=>|[:=])[ \t]{0,40}$/, '')
    .trim();
}

/**
 * REQ-SB-SEC-050 (§7.4). Map a value shape to its SIGNAL, or null if the value is
 * not one of the signal shapes. The referenced name is echoed only when it
 * normalizes equal to the assignment's own key — every other case emits the bare
 * `[ENV_REF]`.
 */
function signalForValue(keyPrefix: string, value: string): string | null {
  if (PLACEHOLDER_VALUE.test(value)) return REDACTED_PLACEHOLDER;
  const m = value.match(ENV_REF_VALUE);
  if (!m) return null;
  const name = m[1] ?? m[2] ?? m[3] ?? m[4] ?? '';
  if (!name) return ENV_REF;
  // REQ-SB-SEC-066 (CISO N-2): emit the NORMALIZED name, never the raw match.
  // The branch is taken only when the two normalize equal, so the normalized form
  // is derivable entirely from the key — whereas the raw name additionally echoes
  // its CASE PATTERN, which the key does not carry (`DB_PASSWORD=$dB_pAsSwOrD` used
  // to emit `[ENV_REF:dB_pAsSwOrD]`). Accepted consequence: `[ENV_REF:DB_PASSWORD]`
  // is emitted where the source said `$db_password`.
  return normalizeKeyName(name) === normalizeKeyName(keyNameOfPrefix(keyPrefix))
    ? `[ENV_REF:${normalizeKeyName(name)}]`
    : ENV_REF;
}

/**
 * REQ-SB-SEC-046 — is the backtick that follows an assignment operator OPENING
 * this assignment's value, or CLOSING a markdown code span that opened before the
 * key? Returns true for the CLOSING case, in which the assignment's value is EMPTY
 * and there is nothing to redact.
 *
 * THE DEFECT THIS EXISTS TO FIX (measured 2026-08-18, recorded in
 * docs/analysis/inc-n-confabulation-closure-2026-08-18.md §13). On a finding
 * description line citing an anchor beside an empty-valued assignment —
 *
 *     - `.env.example:27` — ships `ECONOMICS_JWT_SECRET=` (empty).
 *
 * — the trailing backtick CLOSES the span that opened before `ECONOMICS`. Two
 * sites read it as an opener and redacted the wrong span, emitting
 * ``- `[REDACTED]` — ships `ECONOMICS_JWT_SECRET=` (empty).``: the citation anchor
 * destroyed, the assignment left in place. That is a false-positive redaction of
 * EVIDENCE, never a leak (an empty value carries nothing), and it made BRD §6.2
 * MUST-FIND-2 unsatisfiable end to end on this fixture regardless of transport.
 *
 * THE TEST IS DELIBERATELY LOCAL, NOT A PARITY COUNT. Counting backticks to the
 * left and asking "is the count odd" looks equivalent and is not: it generalises
 * to `'` and `"`, where ordinary prose is routinely unbalanced (`don't`, an inch
 * mark), so an odd count would suppress redaction of a GENUINE quoted secret. This
 * test instead requires a single exact shape — the delimiter sits immediately
 * before the key, and no delimiter sits between the key and the candidate — so it
 * cannot be satisfied by unbalanced prose anywhere else on the line. The
 * `don't set password: '…'` and `a 6" pipe, password: `…`` arms in
 * req-sb-sec-046-empty-value-anchor.test.ts are the negative controls for exactly
 * that distinction.
 *
 * BACKTICKS ONLY, AND WHY IT IS NOT GENERALISED (disclosed residual). The same
 * evidence destruction exists for `'`- and `"`-delimited spans (`He wrote
 * "DB_PASSWORD=" and then …`). It is NOT fixed here because the one shape this
 * test cannot disambiguate — `X KEY=X value X`, three unbalanced delimiters —
 * currently REDACTS for `'`/`"`, so extending the test there would convert a
 * redaction into a LEAK. For backticks that same shape (``  `PASSWORD=`secret` ``)
 * already leaks on the shipped redactor, so applying the test to backticks is
 * leak-NEUTRAL by measurement. A missed secret is worse than a lost anchor, so the
 * `'`/`"` arm stays as it is until it can be closed without that trade.
 */
function backtickClosesCodeSpan(haystack: string, keyStart: number, prefix: string): boolean {
  if (keyStart === 0) return false;
  if (haystack[keyStart - 1] !== '`') return false;
  // A delimiter inside the prefix means the prefix consumed the span's closer
  // itself — the JSON/YAML `"key": "value"` and PHP `'key' => 'value'` shapes,
  // where the candidate genuinely OPENS the value. Without this the single most
  // common config shape on earth would stop being redacted.
  if (prefix.includes('`')) return false;
  // An ESCAPED backtick opens no span, so it cannot be the one this would close.
  let backslashes = 0;
  for (let k = keyStart - 2; k >= 0 && haystack[k] === '\\'; k--) backslashes++;
  return backslashes % 2 === 0;
}

/**
 * Structural punctuation that may trail an unquoted value (`secret: abc123,`).
 * Preserved verbatim after the marker so redaction cannot mangle the surrounding
 * syntax the reviewer is reading.
 *
 * `>` is deliberately NOT included. The original reason (it terminates
 * `<your-key-here>`, "which must stay recognizable") no longer holds — after
 * REQ-SB-SEC-050 that value emits `[REDACTED:PLACEHOLDER]` rather than staying
 * visible. The exclusion is kept because it is MORE load-bearing after
 * REQ-SB-SEC-049: `>` is a YAML folded-scalar indicator, and consuming it as
 * trailing punctuation would corrupt the block-scalar rules.
 */
const TRAILING_PUNCTUATION = /[),;}\]]+$/;

/**
 * Decide whether an assigned value is credential material, and build its
 * replacement. Returns null to leave the match untouched.
 *
 * Doing the decision in a callback (rather than in the regex) is deliberate: it
 * keeps every pattern free of the lookarounds and alternation-with-overlap shapes
 * that cause catastrophic backtracking.
 *
 * REQ-SB-SEC-047 (R2-C1, BLOCKING) — ANCHORED idempotence. This function used to
 * decide "already redacted" with `if (value.includes(REDACTED)) return null`.
 * Containment is NOT proof of prior redaction: it is an attacker-satisfiable
 * predicate over a value the attacker controls (any `.env`, Dockerfile, compose
 * file or k8s manifest in the scan target). `DB_PASSWORD=[REDACTED]s3cr3tp4ssw0rd`
 * returned UNCHANGED and the live secret transited to the API and into persisted
 * findings. The test is now anchored: strip every shape in
 * {@link EMITTED_MARKER_RE} and judge the RESIDUE.
 *
 * Marker stripping runs BEFORE {@link TRAILING_PUNCTUATION} is consulted, and the
 * fail-closed branch's trailing punctuation is computed from the RESIDUE rather
 * than the raw value. Otherwise a marker's own closing `]` is consumed as
 * structural punctuation, the marker no longer matches, and the value takes the
 * wrong branch: for `s3cr3tp4ssw0rd[REDACTED]`, punctuation-first leaves
 * `s3cr3tp4ssw0rd[REDACTED` and emits `[REDACTED]]`; marker-first emits `[REDACTED]`.
 */
function redactedValueOrNull(keyPrefix: string, value: string): string | null {
  // REQ-SB-SEC-047: count and strip in ONE pass. A counting replacer avoids the
  // `lastIndex` statefulness a `/g` RegExp would carry across separate `.test()`
  // calls; `.replace()` resets it.
  let markers = 0;
  const residue = value.replace(EMITTED_MARKER_RE, () => {
    markers++;
    return '';
  });
  if (markers > 0) {
    // The value IS marker(s) — genuine idempotent no-op. This is the branch that
    // preserves today's correct behaviour on already-redacted text.
    if (residue.trim().length === 0) return null;
    // Live material riding alongside a marker — FAIL CLOSED to a single marker.
    return REDACTED + (residue.match(TRAILING_PUNCTUATION)?.[0] ?? '');
  }

  if (value.length < MIN_VALUE_CHARS) return null;

  // REQ-SB-SEC-050 signals, tested against the RAW value FIRST: a placeholder's
  // closing `}}` and an env reference's closing `}` are themselves members of
  // TRAILING_PUNCTUATION and would otherwise be stripped into `trailing`, leaving a
  // residue that matches neither shape.
  const rawSignal = signalForValue(keyPrefix, value);
  if (rawSignal !== null) return rawSignal;

  const trailing = value.match(TRAILING_PUNCTUATION)?.[0] ?? '';
  const core = trailing ? value.slice(0, value.length - trailing.length) : value;
  if (core.length < MIN_VALUE_CHARS) return null;

  const coreSignal = signalForValue(keyPrefix, core);
  if (coreSignal !== null) return coreSignal + trailing;

  if (NON_CREDENTIAL_VALUE.test(core)) return null;
  return REDACTED + trailing;
}

/**
 * Ordered rule set. High-signal SHAPE rules run first so that, e.g., an
 * `Authorization: Bearer eyJ…` header has its token redacted by shape before the
 * generic assignment rule ever looks at it.
 *
 * ReDoS (REQ-SB-SEC-045 acceptance criterion): every quantifier below is either
 * bounded (`{n,m}`) or open-ended on a SINGLE character class with no enclosing
 * quantifier — the latter is linear, which is why the value quantifiers are `{6,}`
 * rather than `{6,400}`. A ceiling on the value would be worse than useless here: the
 * regex would match the first 400 characters of a 500-character secret and leave the
 * last 100 in the prompt. There is no nested quantifier and no quantified alternation
 * with overlapping branches. `llm-agent.test.ts` asserts the consequence with a
 * 100 KB pathological input and a wall-clock bound.
 */
const REDACTION_RULES: RedactionRule[] = [
  // AWS access key IDs
  { regex: /AKIA[0-9A-Z]{16}/g, replace: () => REDACTED },
  // PEM private key blocks (any key type)
  {
    regex: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/g,
    replace: () => REDACTED,
  },
  // JWTs: three dot-separated base64url segments starting `eyJ` ({"…)
  {
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/g,
    replace: () => REDACTED,
  },
  // Anthropic API keys
  { regex: /\bsk-ant-[A-Za-z0-9_-]{8,}/g, replace: () => REDACTED },
  // Stripe live/test secret keys
  { regex: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}/g, replace: () => REDACTED },
  // Generic `sk-` provider keys (OpenAI-shaped)
  { regex: /\bsk-[A-Za-z0-9]{20,}/g, replace: () => REDACTED },
  // GitHub personal-access / OAuth / server / refresh tokens
  { regex: /\bgh[pousr]_[A-Za-z0-9]{16,}/g, replace: () => REDACTED },
  { regex: /\bgithub_pat_[A-Za-z0-9_]{20,}/g, replace: () => REDACTED },
  // Slack tokens
  { regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, replace: () => REDACTED },
  // Google API keys
  { regex: /\bAIza[A-Za-z0-9_-]{35}/g, replace: () => REDACTED },
  // Bearer tokens
  { regex: /\bBearer\s+[A-Za-z0-9._-]{8,}/g, replace: () => `Bearer ${REDACTED}` },
  // R2-K1 / REQ-SB-SEC-051: a Basic header IS a live credential (base64 user:pass).
  // The Bearer equivalent has existed since round 1; this was the asymmetry.
  // `basic` stays in NON_CREDENTIAL_VALUE's scheme-word list — that governs assigned
  // VALUES, not this shape rule, and the two do not interact.
  { regex: /\bBasic\s+[A-Za-z0-9+/=]{8,}/g, replace: () => `Basic ${REDACTED}` },
  // Credentials embedded in a URI's userinfo: scheme://user:password@host.
  // This is how `DATABASE_URL=postgres://user:p4ssw0rd@db:5432/app` leaked — the key
  // name carries no secret-ish token, so only a URI-shaped rule can catch it.
  {
    // REQ-SB-SEC-065 (R2A-5): the username quantifier is `{0,64}`, NOT `{1,64}`.
    // `redis://:pw@cache:6379` has an EMPTY username — valid URI syntax and the
    // idiomatic form for Redis and any service authenticating by password alone.
    // With a `{1,64}` floor the rule did not fire, and because `REDIS_URL` carries
    // no secret-ish token no key-driven rule covered it either: this shape rule is
    // the only control, so the hole was a total leak.
    // No false positive from the lowered floor: an `@` after the password segment
    // is still mandatory and `[^\s@/]+` cannot cross a `/`, so a bare
    // `https://example.com:8080/path` still does not match (pinned by R3-T24).
    // Linearity: lowering a bounded quantifier's floor does not change backtracking
    // structure — the following `:` remains a mandatory pin (REQ-SB-SEC-068).
    regex: /\b([A-Za-z][A-Za-z0-9+.-]{1,20}:\/\/[^\s:@/]{0,64}:)([^\s@/]+)@/g,
    replace: (_m, prefix: string) => `${prefix}${REDACTED}@`,
  },
  // ── REQ-SB-SEC-049 (R2-H3): multi-line block scalars ──────────────────────
  // Placed AFTER the high-signal shape rules (AWS/PEM/JWT/provider/Bearer/Basic/URI)
  // and BEFORE the quoted/unquoted assignment rules. Rationale: a PEM block inside a
  // YAML block scalar should be caught by the PEM rule with its exact boundaries
  // rather than collapsed by M1; and M1-M3 must run before the single-line rules so
  // a block indicator (`|`) is never mistaken for a six-character unquoted value.
  //
  // ReDoS (acceptance criterion, not a suggestion): a naive body such as
  // `(?:[ \t]+[^\n]*\n)+` is CATASTROPHIC — `[ \t]+` and `[^\n]*` overlap inside an
  // outer `+`, so a failure backtracks over the product of per-line indent widths.
  // Every body below instead begins with exactly ONE non-quantified `[ \t]`, then a
  // bounded `[^\n]{0,400}`, then a REQUIRED `\n` per repetition, with an explicitly
  // bounded repetition count. Because `[ \t]` is exactly one character and
  // `[^\n]{0,400}` cannot cross a newline, the split point of each repetition is
  // FORCED — there is no ambiguity to backtrack over, so the pattern is linear in
  // input length regardless of content. `llm-agent.test.ts` proves it with a timing
  // assertion.
  //
  // REQ-SB-SEC-067 / CISO CX-1 — THIS COMMENT WAS FALSE AND IS NOW CORRECTED.
  // It previously read: "over-redaction in the SAFE direction — confidentiality
  // preserved, key lines still visible, bounded at 64 lines." The final clause was
  // the defect. At the 64-line bound the rule did not match, and a non-matching
  // redaction rule emits its input VERBATIM, so a secret past line 64 was released
  // in full. "Bounded at 64 lines" described a ReDoS control while reading as a
  // confidentiality guarantee.
  //
  // The ACTUAL guarantee, as implemented by {@link redactMultilineBlocks}:
  //   - There is no line bound, no per-line length bound and no key-indent bound, so
  //     there is no boundary at which behaviour flips from redacting to emitting.
  //   - Degradation is to OVER-redaction only. A construct the pass mis-scopes
  //     redacts too much; it never emits the body verbatim.
  //   - Sibling keys at an indent <= the key's ARE preserved (indents are compared
  //     directly, which the regex body could not do) — round 2's disclosed collapse
  //     of `  timeout: 30` is discharged, not merely tolerated.
  //   - The one disclosed residual is stated on redactMultilineBlocks: a body line at
  //     indent <= its key's AND itself shaped like a key terminates the block early.
  //
  // M1/M2/M3 REPLACED by a single fail-closed line-walking pass — REQ-SB-SEC-062,
  // -063, -064. See {@link redactMultilineBlocks} for the design and the CISO
  // conditions it discharges. The regex forms are GONE, not disabled: each one
  // failed OPEN past its own bound, emitting the whole block verbatim.
  { fn: redactMultilineBlocks },
  // ── REQ-SB-SEC-051 (R2-K1): secret-ish key with a QUOTED value ────────────
  // One rule PER DELIMITER rather than one back-referenced rule. The old single rule
  // used value class `[^'"`\n]{6,}`, which excludes ALL THREE quote characters, so
  // any value containing any quote matched neither it nor the unquoted rule —
  // `PASSWORD="don't-<secret>"` survived byte-identical.
  //
  // ReDoS proof (required): the two alternation branches are DISJOINT — `[^Q\\\n]`
  // excludes `\`, and `\\.` must begin with `\` — so at every input position exactly
  // one branch can match. A quantified alternation with disjoint branches is
  // deterministic and therefore linear. This is the standard safe string-literal
  // pattern. It must NOT be collapsed into a single rule with `(?!\2)[^\n]|\\.`:
  // that alternation OVERLAPS on `\` and is the exact hazard being avoided. Three
  // literal-delimiter rules are required precisely because a back-reference cannot
  // be excluded from the value class without a lookahead.
  //
  // REQ-SB-SEC-046 — driven by an explicit `exec` cursor rather than
  // `String.replace`. The rule must be able to REJECT a match (the backtick after
  // the operator is a code-span CLOSER, not a value opener — see
  // {@link backtickClosesCodeSpan}) and resume scanning from just after that
  // delimiter. Returning the match unchanged from a `.replace` callback cannot do
  // that: `replace` resumes past the WHOLE match, so a secret assignment sitting
  // inside the span the spurious match spanned would never be examined again —
  // trading one false positive for a miss. The cursor resumes at
  // `keyStart + prefix.length + 1`, i.e. everything after the rejected delimiter
  // is re-scanned, so the rejection can only ever cause MORE matching, not less.
  // On the ordinary "value is not credential material" path the cursor advances
  // exactly as `String.replace` did (past the whole match), so that path's
  // behaviour is byte-identical to before.
  ...['"', "'", '`'].map((q): RedactionRule => {
    const regex = new RegExp(
      `${ASSIGN_PREFIX}(${q})((?:[^${q}\\\\\\n]|\\\\.){${MIN_VALUE_CHARS},})${q}`,
      'gi',
    );
    return {
      fn: (input: string): string => {
        // Constraint mirroring redactMultilineBlocks' rule 2: this `/g` regex is
        // module-scoped, so its `lastIndex` is reset on ENTRY as well as advanced
        // on every path below. No branch below returns without having consumed.
        regex.lastIndex = 0;
        let out = '';
        let cursor = 0;
        let matched = false;
        let m: RegExpExecArray | null;
        while ((m = regex.exec(input)) !== null) {
          const [whole, prefix, quote, value] = m;
          const keyStart = m.index;
          const afterDelimiter = keyStart + prefix.length + quote.length;
          // The delimiter closes a span opened before the key: the value is EMPTY.
          if (q === '`' && backtickClosesCodeSpan(input, keyStart, prefix)) {
            regex.lastIndex = afterDelimiter;
            continue;
          }
          const redacted = redactedValueOrNull(prefix, value);
          if (redacted === null) {
            regex.lastIndex = keyStart + whole.length;
            continue;
          }
          out += input.slice(cursor, keyStart) + `${prefix}${quote}${redacted}${quote}`;
          cursor = keyStart + whole.length;
          regex.lastIndex = cursor;
          matched = true;
        }
        return matched ? out + input.slice(cursor) : input;
      },
    };
  }),
  // Secret-ish key with an UNQUOTED value — `.env`, Dockerfile `ENV`, compose
  // `environment:`, shell `export`. This is the shape finding I-01 measured as
  // surviving; the old rule required a back-referenced quote character.
  //
  // The value class is deliberately NOT widened to admit a bare quote (§17 A3): an
  // unquoted shell value containing a bare quote is not a well-formed shape, and
  // widening it risks this rule consuming a closing quote from an adjacent
  // assignment.
  {
    regex: new RegExp(`${ASSIGN_PREFIX}([^\\s'"\`]{${MIN_VALUE_CHARS},})`, 'gi'),
    replace: (m, prefix: string, value: string) => {
      const redacted = redactedValueOrNull(prefix, value);
      return redacted === null ? m : `${prefix}${redacted}`;
    },
  },
];

// ─── REQ-SB-SEC-062/-063/-064: fail-closed multi-line block redaction ────────
//
// WHY THE REGEX RULES ARE GONE. M1/M2/M3 bounded their bodies (`{1,64}` lines,
// `[^\n]{0,400}` per line, `[ \t]{0,40}` key indent) to guarantee linearity. Those
// bounds did guarantee it — and they also created a CONFIDENTIALITY CLIFF, because
// a redaction rule that does not match emits its input VERBATIM. Padding a block
// past 64 lines released the whole thing. Raising the bound only moves the cliff.
//
// This pass replaces them with a SINGLE FORWARD CURSOR over the input's lines.
// A cursor has no backtracking and no boundary, so it degrades to OVER-redaction
// instead of pass-through.
//
// NORMATIVE IMPLEMENTATION CONSTRAINTS (CISO C-3 — violating any of these
// reintroduces a measured defect, so they are requirements, not style):
//   1. SINGLE FORWARD CURSOR. `i` never decreases. Never restart the scan after a
//      replacement: a restart-based prototype DID NOT TERMINATE and leaked blocks
//      2..n, because the emitted `  [REDACTED]` line is itself more-indented than
//      its key and so re-matches forever.
//   2. NO SHARED `/g` REGEX STATE. Every detector below is non-global and is used
//      via `.match()` on a single line, so no `lastIndex` survives a call. A `/g`
//      detector plus an early return leaves `lastIndex` non-zero and goes BLIND to
//      a secret on the next invocation.
//   3. NO CAP, AND THEREFORE NO OVERFLOW PATH. §4.3(4) proposed a 10,000-line cap
//      that redacted "the remainder of the input" on overflow. That breaks the
//      JSON-structure invariant documented at llm-threatmodel.ts and
//      markdown-generator.ts and relied on by `JSON.parse(redactSecrets(raw))` in
//      llm-triage.ts — the parse throws, both call sites swallow it, and the threat
//      model SILENTLY VANISHES from the report (CISO C-2). A forward cursor is O(N)
//      by construction, so there is no runaway to guard against and the cap has no
//      purpose. Removing it removes the JSON hazard with it.
//
// CRLF (REQ-SB-SEC-062): lines are split with their terminators attached and each
// replacement re-emits THE TERMINATOR IT CONSUMED, so a CRLF document does not
// acquire mixed endings.

/** Leading-whitespace width; a tab counts as one column (only used comparatively). */
function indentWidth(line: string): number {
  let n = 0;
  while (n < line.length && (line[n] === ' ' || line[n] === '\t')) n++;
  return n;
}

/**
 * Does this line open a new key, sequence entry or section at its own indent?
 * This is the TERMINATION test, and it is what keeps sibling keys visible
 * (objective 2) instead of collapsing them into the redacted body.
 */
const SIBLING_KEY =
  /^[ \t]*(?:\||#{1,6}[ \t]|-{3,}[ \t]*$|(?:-[ \t]+)?(?:\[[^\]\n]{1,80}\]|["'`]?(?![A-Za-z0-9]{16,})[A-Za-z0-9_.$-]{1,64}["'`]?[ \t]*(?:=>|[:=])))/;

/** Non-global by constraint 2. Trailing content after the indicator is BOUNDED to
 *  whitespace, a YAML indentation digit and a `#` comment — deliberately not
 *  `[^\n]*`, which would let a prose line like `auth: > see RFC 6749` open a block
 *  and swallow the paragraph after it (CISO R-5). */
const BLOCK_SCALAR_OPEN = new RegExp(
  `^[ \\t]*(?:-[ \\t]{1,8})?['"\`]?${SECRET_KEY}['"\`]?[ \\t]*:[ \\t]*[|>](?:[-+][0-9]?|[0-9][-+]?)?[ \\t]*(?:#[^\\n]{0,200})?$`,
  'i',
);
/** A secret-ish key with an empty value, which a YAML sequence may follow. */
const SEQUENCE_OPEN = new RegExp(
  `^[ \\t]*(?:-[ \\t]{1,8})?['"\`]?${SECRET_KEY}['"\`]?[ \\t]*:[ \\t]*$`,
  'i',
);
/** Triple-quoted opener. String prefixes r/f/b/u/rb are the SAME construct and are
 *  in scope — `PASSWORD = r"""` measured as leaking without them (CISO C-4). */
const TRIPLE_OPEN = new RegExp(
  `${SECRET_KEY}[ \\t]*(?:=>|[:=])[ \\t]*(?:[rRfFbBuU]{1,2})?("""|''')`,
  'i',
);
/** Shell/Ruby `<<EOF`, `<<-EOF`, `<<~EOF` and PHP `<<<EOT`, optionally quoted. */
// Two INDEPENDENT conditions, not one regex. Arbitrary shell can sit between the
// key and the redirection — `PASSWORD=$(cat <<EOF` — so requiring them adjacent
// missed the most common real form. A line that names a secret-ish key AND opens a
// heredoc is treated as a secret heredoc.
const SECRET_KEY_ANYWHERE = new RegExp(SECRET_KEY, 'i');
// A heredoc tag is CONVENTIONALLY uppercase (EOF, EOT, SQL, PASSWORD) or quoted;
// shift/stream operands are not. Combined with "no whitespace before the tag" and
// "not immediately followed by `;`", this separates `cat <<EOF` from `tokens <<
// value`, `out<<val;` and `h<<shift;` WITHOUT the fail-open gates review 4 rejected.
// Disclosed misses, both asserted as negative controls in the frozen corpus
// (inc1-round3-multiline.test.ts):
//   1. a lowercase unquoted tag (`<<eof`);
//   2. whitespace between `<<` and the tag — valid POSIX `cat << EOF`. The tag must
//      abut `<<`, because allowing the space re-opens R3-5: `std::cerr << TOKEN <<
//      endl` carries both a secret-ish key and an uppercase tag, so it would match
//      and consume to EOF. Closing this needs a disambiguator, not a laxer regex.
const HEREDOC_TAG = /<<[<~-]?(?:(["'])([A-Za-z_][A-Za-z0-9_]{0,64})\1|([A-Z_][A-Z0-9_]{0,64}))(?![A-Za-z0-9_;])/;
/**
 * REQ-SB-SEC-069 — the same shape with whitespace between `<<` and the tag, which
 * is valid POSIX (`cat << EOF`) and was previously a disclosed leak.
 *
 * Kept as a SEPARATE pattern rather than making the whitespace optional in
 * `HEREDOC_TAG`, deliberately: the two forms carry different evidence and are
 * armed differently. The abutting form is self-evidencing and needs no terminator;
 * this one is ambiguous with a shift expression and is armed ONLY by a following
 * bare terminator (see `closesAfter` in `redactMultilineBlocks`). One combined
 * regex would lose that distinction and re-open R3-5.
 */
const HEREDOC_TAG_SPACED = /<<[<~-]?[ \t]+(?:(["'])([A-Za-z_][A-Za-z0-9_]{0,64})\1|([A-Z_][A-Z0-9_]{0,64}))(?![A-Za-z0-9_;])/;
/** JS/TS template literal opener. Non-global by constraint 2; the pattern ENDS
 *  with the backtick it matched, which is what {@link templateOpenIndex} reads. */
const TEMPLATE_OPEN = new RegExp(`${SECRET_KEY}[ \\t]*(?:=>|[:=])[ \\t]*\``, 'i');

/**
 * REQ-SB-SEC-046 — index of the backtick that genuinely OPENS a secret-ish
 * assignment's template literal on `line`, or -1 if the line opens none.
 *
 * THIS REPLACES `line.indexOf('`')`, WHICH WAS THE DEFECT. The old branch matched
 * TEMPLATE_OPEN somewhere on the line and then took the FIRST backtick on the
 * whole line as its opener — a different backtick entirely whenever any code span
 * preceded the assignment. Two measured consequences, in OPPOSITE directions:
 *
 *   1. EVIDENCE DESTROYED. ``- `.env.example:27` — ships `KEY=` (empty).`` had its
 *      citation anchor collapsed to `[REDACTED]` while the assignment survived —
 *      §13 of the closure doc, and the reason BRD §6.2 MUST-FIND-2 could not pass.
 *   2. A SECRET RELEASED. ``see `x.ts:1` then const password = ` `` + newline +
 *      secret: the first-backtick span had a closer ON THE SAME LINE, so the
 *      branch redacted that span and `continue`d — never entering the multi-line
 *      consumption, and the real template body was emitted VERBATIM. Pinned as
 *      `NEW COVERAGE` in req-sb-sec-046-empty-value-anchor.test.ts; it was RED
 *      before this change.
 *
 * A rejected candidate does not abandon the line: the scan resumes past it, so a
 * genuine opener later on the same line is still found. Terminates because `base`
 * strictly increases (TEMPLATE_OPEN's match always ends with the backtick, so the
 * next search starts at least one character further on).
 */
function templateOpenIndex(line: string): number {
  let base = 0;
  while (base < line.length) {
    const m = line.slice(base).match(TEMPLATE_OPEN);
    if (!m) return -1;
    const keyStart = base + (m.index ?? 0);
    const backtick = keyStart + m[0].length - 1;
    if (!backtickClosesCodeSpan(line, keyStart, m[0].slice(0, -1))) return backtick;
    base = backtick + 1;
  }
  return -1;
}

/**
 * Split into lines with terminators attached, so each can be re-emitted verbatim.
 * Uses a lookbehind split rather than `split('\n')` + rejoin so a file with no
 * trailing newline round-trips exactly.
 */
function linesWithTerminators(s: string): string[] {
  return s.length === 0 ? [] : s.split(/(?<=\n)/);
}

const stripTerm = (l: string): string => l.replace(/\r?\n$/, '');
const termOf = (l: string): string => l.slice(stripTerm(l).length);

/**
 * Redact secret-bearing multi-line constructs, failing CLOSED.
 *
 * DISCLOSED RESIDUAL 2 (CISO NEW-5, pre-existing and NOT a regression): this pass is
 * INERT on three of the four redaction call sites. `llm-triage.ts`,
 * `llm-threatmodel.ts` and `reports/markdown-generator.ts` redact JSON TEXT, where a
 * newline is the two-character escape `\n` and the whole document is one physical
 * line — so no multi-line construct can be recognised there. M1/M2/M3 had the same
 * property. The load-bearing site, `dispatchTool` on `read_file` output, carries real
 * newlines and IS covered. Do not read the "four-site" invariant as implying
 * multi-line coverage at all four.
 *
 * DISCLOSED RESIDUAL 1 — OPERATOR-ACCEPTED 2026-07-31 (Product Owner). The honest limit
 * of this approach, stated in full because the earlier wording ("shaped like a key,
 * e.g. `user:pass`") materially understated the class and a reader would not have
 * inferred the real one.
 *
 * TWO termination paths can end a block early, not one:
 *   (a) from the SECOND body line onward, a line at an indent <= its key's that
 *       matches {@link SIBLING_KEY};
 *   (b) the blank-line lookahead in `consumeIndentScoped`, which resumes a block
 *       only when the next non-blank line is more-indented or non-structural.
 *
 * This is NOT limited to malformed YAML — an earlier version of this note said
 * "malformed-YAML body", which the CISO refuted with well-formed reproductions.
 * A same-indent YAML sequence is valid and puts EVERY item at indent == keyIndent;
 * sequence items are therefore explicitly exempted from (a).
 *
 * The class of line that terminates is wider than "a key":
 *   - base64 with `=` padding (`WnE3…Yw==`) — the trailing `=` satisfies `name[:=]`.
 *     This is the most common on-disk encoding for secret material (k8s Secrets,
 *     PKCS8 DER, HMAC keys), so it is the realistic case, not a corner case;
 *   - a TOML-section-shaped line (`[blob]`), a markdown heading (`# blob`), a
 *     leading-pipe line (`|blob`), a horizontal rule (`---`);
 *   - any line carrying `:` or `=>` before other text (`k => v`, an ISO timestamp,
 *     a URL).
 *
 * The FIRST body line is exempt — it is unconditionally body — which is what closes
 * the single-line form of every shape above. A genuine sibling key never occupies
 * line 1, so the exemption costs no sibling visibility.
 *
 * WHY IT IS NOT CLOSED: distinguishing a secret body line from a genuine sibling key
 * is not decidable without parsing the host format, and treating every such line as
 * body would collapse arbitrary following configuration — re-creating the
 * over-redaction that swallowed a whole markdown table in a real threat model.
 * Accepted as residual risk rather than traded for that regression.
 */
function redactMultilineBlocks(input: string): string {
  const lines = linesWithTerminators(input);
  const out: string[] = [];
  let i = 0;

  /**
   * REQ-SB-SEC-069 — the terminator index, and why it is shaped this way.
   *
   * `HEREDOC_TAG` requires the tag to ABUT `<<`, so valid POSIX `cat << EOF` was
   * not recognised. Relaxing the regex to permit the space re-opens R3-5:
   * `std::cerr << TOKEN << endl` carries a secret-ish key AND an uppercase tag, so
   * it would match and consume to EOF. The requirement is explicit that closing
   * this "needs a disambiguator, not a laxer regex".
   *
   * The disambiguator: a spaced-form heredoc is only real if a BARE TERMINATOR for
   * its tag appears LATER in the input. A shift expression has no such line.
   *
   * TWO PROPERTIES ARE LOAD-BEARING.
   *
   * (1) POSITIONAL — values are line indices, not booleans. An unqualified
   *     "has this tag ever appeared bare?" map lets an EARLIER bare `TOKEN` arm
   *     redaction on a LATER `std::cerr << TOKEN`, which is R3-5 by another route.
   *     Caught by the CISO gate (C-10), not by a test.
   *
   * (2) BUILT ONCE — a single O(n) pass here, not a scan per candidate line. The
   *     gate removed at R4-1 was O(remaining) PER heredoc-shaped line and made the
   *     whole pass QUADRATIC: 100 KB of ordinary compact C++ cost 1266ms against
   *     6.3ms, and 32k lines took 12.4s. Reintroducing that cost would not be a
   *     fix. `inc1-round3-multiline.test.ts` asserts the scaling ratio.
   *
   * This index arms ONLY the spaced form. The abutting form is untouched and still
   * needs no terminator, because that path fails CLOSED — an unterminated
   * `PASSWORD=<<EOF` consumes to EOF and redacts, which is the behaviour R4-1b
   * exists to hold. Requiring a terminator there would trade over-redaction for
   * pass-through, which this module's invariant forbids.
   */
  // TWO indices, because the INDENT a genuine terminator may carry depends on the
  // opener form, and the opener is known only at the candidate line:
  //   - `terminatorLines` — the terminator sits at COLUMN 0. Valid for every form.
  //   - `tabIndentedTerminators` — the terminator carries leading TABS only. Valid
  //     ONLY for `<<-`/`<<~`, whose entire purpose is to strip leading tabs from the
  //     body and the closer so a heredoc can sit inside a function, `if` or loop.
  // Splitting the index is what lets the POSIX rule be applied instead of a blanket
  // column-0 rule. A blanket rule would close the false-arm below but leave real
  // `cat <<- EOF > /run/secrets/db_password` heredocs UNARMED — trading over-redaction
  // for a leak, which is the more expensive failure and the one this control exists to
  // prevent. Measured as a red arm in inc1-round3-multiline.test.ts before this shape.
  const terminatorLines = new Map<string, number[]>();
  const tabIndentedTerminators = new Map<string, number[]>();
  for (let k = 0; k < lines.length; k++) {
    // A bare terminator carrying only the punctuation that actually closes a spaced
    // heredoc: PHP's canonical `EOT;`, and `EOT)` when the heredoc is a call argument.
    // Two narrowings are load-bearing, because this index ARMS the ambiguous spaced
    // form and the earlier `.trim()` + `[;),.]*` shape let an ordinary code token arm
    // it: `  TOKEN,` — a C++/Rust enum member, a Go embedded field, an argument on its
    // own line — counted as "a bare terminator closes later", so a PRECEDING
    // `std::cerr << TOKEN << endl` was read as a heredoc and the real source between
    // them was replaced by `[REDACTED]`. `closesAfter` defends the terminator-appears-
    // EARLIER position; this is the LATER position, which it does not reach.
    //   - INDENT, classified rather than discarded: an enum member, a struct field and
    //     an argument line are SPACE-indented, or tab-indented inside a brace block
    //     that no `<<-` opened. `.trim()` erased exactly the evidence that separates
    //     them from a closer. Space-indentation disqualifies a terminator outright —
    //     POSIX `<<-` strips TABS only, so a space-indented closer does not close a
    //     real `<<-` heredoc either.
    //   - `;)` only: no closer ends in `,`, which is exactly what an enum member and an
    //     argument line end in. `.` closes nothing either.
    // The abutting form never consults either index and keeps its fail-CLOSED behaviour
    // untouched. Still ONE pass and one regex per line — the R4-1 quadratic pre-scan is
    // not reintroduced by adding a second map.
    const m = stripTerm(lines[k]).match(/^([ \t]*)([A-Za-z_][A-Za-z0-9_]{0,64})[;)]*[ \t]*$/);
    if (!m) continue;
    // Tabs only. Any space in the indent disqualifies the line for both indices.
    const index = m[1] === '' ? terminatorLines : m[1].includes(' ') ? null : tabIndentedTerminators;
    if (!index) continue;
    const at = index.get(m[2]);
    if (at) at.push(k); else index.set(m[2], [k]);
  }
  /**
   * Is there a bare terminator for `tag` strictly after line `from`?
   *
   * `tabIndentOk` must be set ONLY for the `<<-`/`<<~` openers that genuinely strip
   * leading tabs. Setting it for plain `<<` would re-open the false-arm: a Go embedded
   * field is a bare tab-indented identifier, so `x := 1 << TOKEN` would arm again.
   */
  const closesAfter = (tag: string, from: number, tabIndentOk: boolean): boolean => {
    // Indices are pushed in ascending order, so the last one is the max.
    const at = terminatorLines.get(tag);
    if (at && at[at.length - 1] > from) return true;
    if (!tabIndentOk) return false;
    const tabbed = tabIndentedTerminators.get(tag);
    return tabbed !== undefined && tabbed[tabbed.length - 1] > from;
  };

  /** Consume an indent-scoped body starting at `i`; returns lines consumed. */
  const consumeIndentScoped = (keyIndent: number, inSequence = false): number => {
    let consumed = 0;
    while (i < lines.length) {
      const body = stripTerm(lines[i]);
      if (body.trim() === '') {
        // A blank line continues the block ONLY if the block genuinely resumes after
        // it. Consuming blanks unconditionally is how this pass swallowed an entire
        // markdown table in a real threat model: `signing_key: |` + body + blank +
        // `| entry_point | … |`, where a table row is not a "sibling key" and so was
        // read as more body. Look ahead to the next non-blank line and stop unless it
        // is more-indented than the key.
        let k = i;
        while (k < lines.length && stripTerm(lines[k]).trim() === '') k++;
        // R3-6: require a STRUCTURAL resumption test here too. Terminating on indent
        // alone let a post-blank line that is plainly secret material (pure base64,
        // no key shape) end the block and escape.
        const after = k < lines.length ? stripTerm(lines[k]) : '';
        if (k >= lines.length || (indentWidth(after) <= keyIndent && SIBLING_KEY.test(after)))
          break;
        consumed += k - i;
        i = k;
        continue;
      }
      // The FIRST body line is unconditionally body. A secret is frequently
      // base64 with `=` padding (k8s Secrets, PKCS8 DER, HMAC keys), which
      // satisfies the `name[:=]` shape and so terminated the block immediately,
      // releasing it verbatim. Same for `[blob]`, `# blob` and `|blob`. Deferring
      // the sibling test by one line closes that whole class while leaving
      // sibling preservation intact — a real sibling never occupies line 1.
      // R3-1: in a sequence, a `-` item at the key's own indent is a CONTINUATION of
      // the block, not a sibling. `password:\n- a\n- b` is valid YAML and every item
      // sits at indent == keyIndent, so the plain sibling test ended the block at
      // item 2 and released the rest.
      const seqItemHere = inSequence && indentWidth(body) === keyIndent && /^[ \t]*-/.test(body);
      if (!seqItemHere && consumed > 0 && indentWidth(body) <= keyIndent && SIBLING_KEY.test(body))
        break;
      consumed++;
      i++;
    }
    return consumed;
  };

  while (i < lines.length) {
    const raw = lines[i];
    const line = stripTerm(raw);
    /** The terminator this line actually had — '' at EOF with no trailing newline.
     *  Re-emitted verbatim so a CRLF document keeps CRLF and a file with no final
     *  newline does not acquire one. */
    const rawTerm = termOf(raw);
    /** For SYNTHESIZED lines only (the `[REDACTED]` body), which need some
     *  terminator; match the key line's style, defaulting to LF. */
    const bodyTerm = rawTerm || '\n';

    // FAST PATH. Every construct below requires `:`, `=` or a backtick on its
    // OPENING line (block scalar and sequence need `:`; triple-quote, heredoc and
    // template literal need `:` or `=`; a heredoc needs `<`, because HEREDOC_OPEN
    // makes the assignment operator OPTIONAL and `read -r PASSWORD <<EOF` carries
    // none of the others — omitting `<` made this fast path a heredoc BYPASS).
    // Lines without one cannot open a block, so
    // skipping the five detector regexes for them keeps this pass negligible on
    // ordinary prose — without it the added per-line work pushed the 100 KB
    // pathological-input budget from ~90ms to 130ms.
    if (
      line.indexOf(':') === -1 &&
      line.indexOf('=') === -1 &&
      line.indexOf('`') === -1 &&
      line.indexOf('<') === -1
    ) {
      out.push(raw);
      i++;
      continue;
    }

    if (BLOCK_SCALAR_OPEN.test(line)) {
      const keyIndent = indentWidth(line);
      out.push(raw);
      i++;
      if (consumeIndentScoped(keyIndent) > 0) out.push(`  ${REDACTED}${bodyTerm}`);
      continue;
    }

    if (SEQUENCE_OPEN.test(line)) {
      const keyIndent = indentWidth(line);
      const next = i + 1 < lines.length ? stripTerm(lines[i + 1]) : '';
      // NEW-1: `>=`, not `>`. `password:\n- secret` is how docker-compose and
      // .gitlab-ci.yml are written; requiring extra indent leaked it in full.
      if (/^[ \t]*-/.test(next) && indentWidth(next) >= keyIndent) {
        out.push(raw);
        i++;
        if (consumeIndentScoped(keyIndent, true) > 0) out.push(`  - ${REDACTED}${bodyTerm}`);
        continue;
      }
    }

    const triple = line.match(TRIPLE_OPEN);
    if (triple) {
      const delim = triple[1];
      const openEnd = (triple.index ?? 0) + triple[0].length;
      const sameLineClose = line.indexOf(delim, openEnd);
      if (sameLineClose !== -1) {
        out.push(`${line.slice(0, openEnd)}${REDACTED}${delim}${line.slice(sameLineClose + delim.length)}${rawTerm}`);
        i++;
        continue;
      }
      // Emit with the terminator of the CLOSING line, not the opener's, so the
      // collapsed span ends the way the original span ended.
      i++;
      while (i < lines.length && !stripTerm(lines[i]).includes(delim)) i++;
      const closeTerm = i < lines.length ? termOf(lines[i]) : '';
      out.push(`${line.slice(0, openEnd)}${REDACTED}${delim}${closeTerm}`);
      if (i < lines.length) i++; // consume the closing-delimiter line
      continue;
    }

    // R3-5: the key must appear BEFORE the redirection. Testing the whole line let
    // `std::cerr << sessionToken`, `tokens << value` and `mask = salt << shiftBits`
    // open a heredoc that then consumed to EOF — 502 lines in, 3 out. That is
    // scanner blindness, the defect class this workstream exists to remove.
    // R4-1/R4-2/R4-3/R4-4: BOTH prior gates are gone.
    //  - The terminator-existence pre-scan was O(remaining) PER heredoc-shaped line
    //    and ran before the key test, making the whole pass QUADRATIC: 100 KB of
    //    ordinary compact C++ cost 1266ms vs 6.3ms, and 32k lines 12.4s. It was also
    //    fail-OPEN — no exact bare terminator (PHP's canonical `EOT;`, an
    //    unterminated heredoc) meant the body was emitted VERBATIM.
    //  - "secret-ish key strictly left of `<<`" was fail-OPEN too: the key is
    //    routinely in the tag or the redirect target (`cat <<EOF > .env.password`).
    // Both violated this module's own invariant that degradation is to
    // OVER-redaction, never to pass-through. Recognition is now purely SHAPE-based
    // and single-pass; consumption below runs to the terminator or to EOF, and
    // ALWAYS redacts.
    // The abutting form first — unchanged, self-evidencing, needs no terminator.
    let heredocTag = line.match(HEREDOC_TAG);
    // REQ-SB-SEC-069: only if that misses, try the spaced form — and arm it ONLY
    // when a bare terminator for its tag appears LATER. `std::cerr << TOKEN <<
    // endl` matches this pattern and is rejected here, which is what keeps R3-5
    // closed while `cat << EOF` ... `EOF` is recognised.
    if (!heredocTag) {
      const spaced = line.match(HEREDOC_TAG_SPACED);
      // Which INDENT the terminator may carry is a property of the opener, so it is
      // read off the match text rather than a capture group — adding a group here would
      // renumber `[2] ?? [3]`, which the tag extraction below shares with HEREDOC_TAG.
      // `<<-` (POSIX) and `<<~` strip leading tabs from the closer; plain `<<` and
      // PHP's `<<<` do not, and `<<<` is also bash's here-STRING, where a later
      // tab-indented word is coincidence rather than a terminator.
      const stripsTabs = spaced !== null && /^<<[-~]/.test(spaced[0]);
      if (spaced && closesAfter(spaced[2] ?? spaced[3], i, stripsTabs)) heredocTag = spaced;
    }
    const heredoc = heredocTag && SECRET_KEY_ANYWHERE.test(line) ? heredocTag : null;
    if (heredoc) {
      const tag = heredoc[2] ?? heredoc[3];
      out.push(raw);
      i++;
      let closed = false;
      while (i < lines.length) {
        const body = stripTerm(lines[i]).trim();
        // The closer is the bare tag, optionally followed by the host language's
        // punctuation: PHP writes `EOT;` (its canonical form — an earlier exact-match
        // test made every real PHP heredoc unrecognisable), and `EOT)` appears when
        // the heredoc is a call argument.
        if (body === tag || /^[;),.]*$/.test(body.slice(tag.length)) && body.startsWith(tag)) {
          closed = true;
          break;
        }
        i++;
      }
      out.push(`${REDACTED}${bodyTerm}`);
      if (closed) {
        out.push(lines[i]);
        i++;
      }
      continue;
    }

    // REQ-SB-SEC-046: the opener is the backtick TEMPLATE_OPEN itself matched, not
    // whichever backtick happens to come first on the line. -1 means every
    // candidate on this line was a code-span CLOSER (an EMPTY assignment value),
    // so the line opens no block and falls through to be emitted verbatim.
    const openIdx = templateOpenIndex(line);
    if (openIdx !== -1) {
      const rest = line.slice(openIdx + 1);
      const closeOnLine = /(?<!\\)`/.exec(rest);
      if (closeOnLine) {
        out.push(
          `${line.slice(0, openIdx + 1)}${REDACTED}${rest.slice(closeOnLine.index)}${rawTerm}`,
        );
        i++;
        continue;
      }
      i++;
      while (i < lines.length && !/(?<!\\)`/.test(stripTerm(lines[i]))) i++;
      const closeTerm = i < lines.length ? termOf(lines[i]) : '';
      out.push(`${line.slice(0, openIdx + 1)}${REDACTED}\`${closeTerm}`);
      if (i < lines.length) i++;
      continue;
    }

    out.push(raw);
    i++;
  }

  const joined = out.join('');
  // NEW-4: a synthesized `[REDACTED]` line always carries a terminator, so an input
  // with no final newline used to acquire one. Restore the original ending rather
  // than special-casing every emit site.
  if (!/\n$/.test(input) && /\r?\n$/.test(joined)) return joined.replace(/\r?\n$/, '');
  return joined;
}

/**
 * Redact common secret material from text.
 *
 * Two call sites, both mandatory:
 *  - INPUT (spec §11 R3): every `tool_result` carrying scan-target content, at the
 *    single chokepoint in {@link dispatchTool}.
 *  - OUTPUT (REQ-SB-SEC-046 / control C-35, CISO finding I-02): every model-authored
 *    string before it is persisted, in `llm-vuln-scan`, `llm-threatmodel`,
 *    `llm-triage` and `llm-patch`. A model that read a secret can quote it back into
 *    a finding, and from the `findings` table it reaches markdown, PDF, SARIF, REST
 *    and MCP.
 *
 * Best-effort defense-in-depth, NOT a guarantee — the consent text must say so
 * (CISO M-5). Redaction is idempotent: re-running it over already-redacted text
 * yields the same string, so applying it on both paths is safe.
 */
export function redactSecrets(content: string): string {
  let out = content;
  for (const rule of REDACTION_RULES) {
    out =
      'fn' in rule
        ? rule.fn(out)
        : out.replace(rule.regex, rule.replace as (substring: string, ...args: unknown[]) => string);
  }
  return out;
}
