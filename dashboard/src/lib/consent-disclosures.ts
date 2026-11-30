/**
 * THE FOUR CONSENT DISCLOSURES — REQ-SB-SEC-035 (dashboard copy).
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THIS FILE IS A MIRROR. DO NOT EDIT IT ALONE.
 * ────────────────────────────────────────────────────────────────────────────
 * Every constant below must stay BYTE-IDENTICAL to the one of the same name in
 * `backend/src/services/consent/consent-disclosures.ts`, which is where the
 * rationale for each sentence lives and which is the copy the backend stamps
 * into `consent_events.disclosure_version`.
 *
 * Two copies exist because the two live in different TypeScript projects —
 * `backend/tsconfig.json` sets `rootDir: src`, and a Next build will not reach
 * into `backend/` — so no runtime import is available in either direction. The
 * repo's established answer to exactly this situation is the `init.sql` /
 * migration-025 pair, which `llm-disclosure.test.ts:157` asserts IDENTICAL
 * rather than similar. `backend/src/services/consent/consent-disclosures.test.ts`
 * reads this file and does the same, so a one-sided edit is a red test.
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
 * The four, in the order RULING SB-CISO-001 Part 5 names them. The consent
 * control maps over this rather than enumerating the constants by hand, so a
 * surface cannot show three of four by forgetting one.
 */
export const CONSENT_DISCLOSURES = [
  DISCLOSURE_DESTINATION,
  DISCLOSURE_ACCOUNT,
  DISCLOSURE_TRANSCRIPT,
  DISCLOSURE_REDACTION,
] as const;
