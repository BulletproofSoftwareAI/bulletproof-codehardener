/**
 * ─────────────────────────────────────────────────────────────────────────────
 * THE FOUR CONSENT DISCLOSURES — REQ-SB-SEC-035
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * RULING SB-CISO-001 Part 5: "A consent gate that misdescribes the flow is not
 * consent." The ruling names exactly four things the consent text MUST state:
 *
 *   1. the egress destination
 *   2. the account under which egress occurs
 *   3. that a transcript containing the source may persist on the host
 *   4. that secret redaction is best-effort and does not apply to
 *      model-visible content
 *
 * Each is one exported constant below, in that order. `consent-disclosures.test.ts`
 * pins them.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHY THERE ARE TWO COPIES OF THIS FILE
 * ─────────────────────────────────────────────────────────────────────────────
 * The text has to be rendered by the dashboard (`dashboard/src/lib/consent-disclosures.ts`)
 * and asserted by a backend test, and the two live in different TypeScript
 * projects: `backend/tsconfig.json` sets `rootDir: src`, so backend code cannot
 * import across the package boundary, and a Next build will not reach into
 * `backend/` either. A runtime import is therefore not available in either
 * direction.
 *
 * The repo already answered this exact question for the REQ-SB-073 disclosure,
 * which lives in `postgres/init.sql` and again in migration 025:
 * `llm-disclosure.test.ts:157` asserts the two are IDENTICAL, not merely similar,
 * because "if these two drift, the text an operator reads depends on how their
 * database was built". Same shape here. `consent-disclosures.test.ts` reads the
 * dashboard file from disk and asserts every constant in it is byte-identical to
 * the constant of the same name here. Drift is a red test, not a review catch.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * ACCURACY IS THE REQUIREMENT, NOT COVERAGE
 * ─────────────────────────────────────────────────────────────────────────────
 * The row's acceptance is "Review confirms each of the four disclosures is
 * present AND ACCURATE". Two of the four are easy to get wrong in opposite
 * directions, so both are stated deliberately:
 *
 *   - DESTINATION/ACCOUNT: since 0.2.2 NO transport is configured by default;
 *     the operator chooses one (docs/AI-TRANSPORTS.md). On the runner (bridge)
 *     transport the `claude` CLI in the operator-hosted `llm-runner` container
 *     relays under the HOST OPERATOR'S OWN credentials rather than a product API
 *     key. Saying "we send it to our API" would be false; so would saying
 *     "nothing leaves" — the prompt does. (v1 of this text described the 0.2.1
 *     host bridge as "the shipped default"; v2 is the 0.2.2 wording.)
 *
 *   - TRANSCRIPT: `--no-session-persistence` and the `-c/--continue/-r/--resume`
 *     ban landed in `scripts/claude-bridge.mjs` (`:810`, `:174`) AFTER the ruling
 *     was written, so the local plaintext copy the ruling described is suppressed
 *     in the shipped configuration. That does NOT let the disclosure be dropped:
 *     the suppression is a property of how this product invokes a CLI installed
 *     on a machine the product does not own, and anything already transmitted is
 *     retained at the destination beyond the product's reach. The disclosure says
 *     "may persist" and then says precisely what is and is not suppressed. The
 *     obligation is not softened; the description is made true.
 *
 * `SECURITY.md` §8.3 carries the same four facts and is pinned against this file
 * by the same test — the prose site is where the previous disclosure defect
 * (REQ-SB-073) actually shipped.
 */

/**
 * The version stamped into every `consent_events.disclosure_version`.
 *
 * BUMP THIS WHENEVER ANY OF THE FOUR STRINGS BELOW CHANGES. A consent recorded
 * against text that has since been edited is only auditable if the ledger names
 * the text that was actually shown; a stale version silently reattributes an old
 * decision to new wording. The test asserts the dashboard copy carries the same
 * version, so a one-sided edit cannot ship.
 */
export const CONSENT_DISCLOSURE_VERSION = 'sec-035-v2';

/** (1) Where the data goes. */
export const DISCLOSURE_DESTINATION =
  'Where it goes: enabling LLM analysis sends scan-derived content to Anthropic, over the one transport '
  + 'the operator of this installation has configured. None is configured by default, and then nothing is sent. '
  + 'On the runner (bridge) transport that is the `claude` CLI in the llm-runner container the operator hosts, which relays to Anthropic; '
  + 'what is sent is the prompt — file paths, line numbers, CWE ids, scanner titles and descriptions, '
  + 'and the code-analysis summary — and no file contents, because that path is single-shot and is given no file tools. '
  + 'If the operator has configured ANTHROPIC_API_KEY instead, the destination is api.anthropic.com directly and '
  + 'the contents of every file the model reads are sent as well.';

/** (2) Whose account the egress occurs under. */
export const DISCLOSURE_ACCOUNT =
  'Whose account it goes under: on the runner (bridge) transport, egress occurs under '
  + "the host operator's own Claude credentials, the sign-in the operator gave the llm-runner container — not a Code Hardener product API key. "
  + 'It is billed, rate-limited, logged and retained against that account, under whatever terms that account carries, '
  + 'which are not terms Code Hardener negotiates or can see. '
  + 'If the operator has configured ANTHROPIC_API_KEY instead, egress occurs under that key. '
  + 'Code Hardener supplies no credential on either transport.';

/** (3) That a transcript containing the source may persist on the host. */
export const DISCLOSURE_TRANSCRIPT =
  'What may be left behind: a transcript containing your source-derived content may persist on the host machine. '
  + 'This product invokes the CLI with session persistence disabled and refuses the session-reuse flags, '
  + 'and its own bridge audit log records metadata only — never prompt or response bodies — '
  + 'so no scan-derived transcript is written by us. '
  + 'That is a property of how we invoke a CLI installed on a machine we do not own, not a guarantee about the machine: '
  + 'host-side logging, shell history, or any other tool using the same credentials can retain the same content. '
  + 'Anything already sent is retained by Anthropic under the account above, and Code Hardener cannot delete it.';

/** (4) That redaction is best-effort and does not cover model-visible content. */
export const DISCLOSURE_REDACTION =
  'Redaction is best-effort and does not cover what the model reads: secret redaction is applied to tool output '
  + 'on the direct-API transport only. It does not apply to content the model reads directly, '
  + 'and it is pattern-based — a credential it does not recognise is transmitted unredacted. '
  + 'Do not enable this for a project whose working tree holds secrets you could not rotate.';

/**
 * The four, in the order RULING SB-CISO-001 Part 5 names them.
 *
 * Exported as an array so a rendering surface cannot show three of four by
 * forgetting one: the dashboard maps over this, it does not enumerate the
 * constants by hand.
 */
export const CONSENT_DISCLOSURES = [
  DISCLOSURE_DESTINATION,
  DISCLOSURE_ACCOUNT,
  DISCLOSURE_TRANSCRIPT,
  DISCLOSURE_REDACTION,
] as const;
