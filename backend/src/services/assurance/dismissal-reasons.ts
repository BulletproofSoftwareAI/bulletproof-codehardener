/**
 * The reasons the platform writes when IT, not a person, dismisses a finding.
 *
 * Every automatic dismissal stores a `findings.dismissed_reason` that starts with
 * `[Auto] ` and then a fixed prefix naming the mechanism. This is the one list of
 * those prefixes. The writers build their reasons from it (scan.queue.ts,
 * cross-scanner-dedup.ts, framework-suppressions.ts, finding-enrichment.ts,
 * llm-triage.ts; the default-exclusion prefix is left-out.ts's own constant), and
 * the readers classify by it (reports/disposition-data.ts and the report and
 * dashboard summaries built from it). A reader that kept its own copy of a prefix
 * would count a renamed mechanism as "manually dismissed", which is how the
 * disposition summary came to call every automatic dismissal that was not a
 * user suppression rule a manual one.
 *
 * Measured at c23d735 (2026-11-15) by reading every writer of `dismissed_reason`:
 *   scan.queue.ts          enrichment reason (finding-enrichment.ts), carried-forward reason (this branch)
 *   cross-scanner-dedup.ts `[Auto] duplicate of <scanner> finding <rule>`
 *   llm-triage.ts          `[Auto] duplicate of <finding id>`, `[Auto] test/fixture code`, `[Auto] LLM triage: <reason>`
 *   framework-suppressions `[Auto] Framework: <framework> — <reason>`
 *   finding-enrichment.ts  `[Auto] Dataflow analysis confirms input is sanitized: <evidence>`
 *   left-out.ts            `[Auto] Default exclusion <rule>: <why> (<source>)`
 *   suppressions.controller.ts writes the USER'S rule reason (free text, no prefix);
 *   findings.controller.ts and the MCP server write the person's own reason.
 */
import { DEFAULT_EXCLUSION_REASON_PREFIX } from '../scanners/left-out.js';

/** Every automatic reason starts with this. */
export const AUTO_REASON_MARK = '[Auto] ';

/** A dismissal carried over from an earlier scan of the same project (scan.queue.ts). */
export const CARRIED_FORWARD_REASON_PREFIX = '[Auto] Carried forward ';
/** The losing copy of a duplicate: cross-scanner dedup and llm-triage's in-scan dedup. */
export const DUPLICATE_REASON_PREFIX = '[Auto] duplicate of ';
/** framework-suppressions.ts. */
export const FRAMEWORK_REASON_PREFIX = '[Auto] Framework: ';
/** finding-enrichment.ts `shouldAutoSuppress`. */
export const DATAFLOW_REASON_PREFIX = '[Auto] Dataflow analysis confirms input is sanitized: ';
/** llm-triage.ts step 2 (no model call). */
export const TEST_CODE_REASON = '[Auto] test/fixture code';
/** llm-triage.ts step 3, the N-vote majority. */
export const LLM_TRIAGE_REASON_PREFIX = '[Auto] LLM triage: ';
export { DEFAULT_EXCLUSION_REASON_PREFIX };

/** How a dismissal came about. Everything but `user_rule` and `manual` is automatic. */
export type DismissalOrigin =
  | 'default_exclusion'
  | 'carried_forward'
  | 'duplicate'
  | 'framework'
  | 'dataflow'
  | 'test_code'
  | 'llm_triage'
  | 'auto_other'
  | 'user_rule'
  | 'manual';

export interface AutomaticDismissalClass {
  origin: Exclude<DismissalOrigin, 'user_rule' | 'manual' | 'auto_other'>;
  prefix: string;
  /** Short label for a report or dashboard. */
  label: string;
}

/**
 * The automatic classes, in the order a summary lists them. Matched by prefix; a
 * reason is in the first class whose prefix it starts with.
 */
export const AUTOMATIC_DISMISSAL_CLASSES: readonly AutomaticDismissalClass[] = [
  { origin: 'default_exclusion', prefix: DEFAULT_EXCLUSION_REASON_PREFIX, label: 'Default exclusion (a scanner default set it aside)' },
  { origin: 'carried_forward', prefix: CARRIED_FORWARD_REASON_PREFIX, label: 'Carried forward from an earlier scan' },
  { origin: 'duplicate', prefix: DUPLICATE_REASON_PREFIX, label: 'Duplicate of another finding' },
  { origin: 'framework', prefix: FRAMEWORK_REASON_PREFIX, label: 'Framework default (framework-aware suppression)' },
  { origin: 'dataflow', prefix: DATAFLOW_REASON_PREFIX, label: 'Dataflow analysis: input judged sanitized' },
  { origin: 'test_code', prefix: TEST_CODE_REASON, label: 'Test or fixture code (LLM triage, no model call)' },
  { origin: 'llm_triage', prefix: LLM_TRIAGE_REASON_PREFIX, label: 'LLM triage majority vote' },
];

/** Labels for every origin, automatic or not. */
export const DISMISSAL_ORIGIN_LABELS: Readonly<Record<DismissalOrigin, string>> = {
  ...(Object.fromEntries(AUTOMATIC_DISMISSAL_CLASSES.map((c) => [c.origin, c.label])) as Record<AutomaticDismissalClass['origin'], string>),
  auto_other: 'Other automatic dismissal',
  user_rule: "Project suppression rule (the user's own rule)",
  manual: 'Dismissed by a person',
};

/**
 * The automatic class a stored reason belongs to, or null when the reason is not
 * an automatic one. A reason that carries the `[Auto] ` mark but no known prefix
 * is `auto_other`: still automatic, never counted as a person's decision.
 */
export function automaticOriginOf(reason: string | null | undefined): DismissalOrigin | null {
  if (typeof reason !== 'string') return null;
  for (const c of AUTOMATIC_DISMISSAL_CLASSES) if (reason.startsWith(c.prefix)) return c.origin;
  return reason.startsWith(AUTO_REASON_MARK) ? 'auto_other' : null;
}

/**
 * The origin of one dismissed finding. The automatic prefix decides first: a
 * finding the platform dismissed is the platform's dismissal even when a user
 * rule's criteria would also match it. Then a matching user suppression rule; and
 * only what is left is a person's own decision.
 */
export function dismissalOriginOf(reason: string | null | undefined, matchedUserRule: boolean): DismissalOrigin {
  return automaticOriginOf(reason) ?? (matchedUserRule ? 'user_rule' : 'manual');
}
