/**
 * What a scan left out by default, made visible.
 *
 * The rule (owner's ruling, 2026-11-14, "nothing hidden"): a built-in exclusion, a severity floor
 * or an automatic dismissal may stay only if every scan result shows what was left out, by which
 * rule, and why. Two forms carry that:
 *
 *  - `evidence.leftOut` on a scanner's result (types/index.ts, LeftOutByDefault): input or results
 *    that never became findings. Stored with the scan in `scans.scanners_executed`, shown in the
 *    report's "Left out by default" table and on the scanner's card in the dashboard.
 *  - `metadata.defaultExclusion` on a finding: a finding a default rule sets aside. It is still
 *    emitted; the queue stores it dismissed (`ignored`) with the rule as its reason, so it is in the
 *    scan's dismissed findings with the rule and the reason, and never counts as open.
 *
 * A number here is a measurement of THIS scan (files counted in the target, results counted in the
 * tool's own output). A rule whose effect cannot be measured says so with `count: null`; it is never
 * estimated.
 */
import type { LeftOutByDefault, NormalizedFinding } from '../../types/index.js';

export const LEFT_OUT_MAX_EXAMPLES = 20;

/**
 * A rule's text, and the kind of count it reports (`countKind`, types/index.ts). Set `countKind`
 * whenever `what` says the number is not the whole effect (a lower bound, a part not counted, an
 * upper bound); absent is `exact`.
 */
type Rule = Pick<LeftOutByDefault, 'rule' | 'what' | 'why' | 'source' | 'countKind'>;

const examplesOf = (items: readonly string[]): string[] => [...new Set(items)].sort().slice(0, LEFT_OUT_MAX_EXAMPLES);

/**
 * A rule that leaves out files by their path. `files` are the scan target's files, target-relative
 * with forward slashes; `leftOut` says whether the rule leaves a path out. Listed also when it
 * matched nothing (count 0): the rule applied.
 */
export function leftOutFiles(rule: Rule, files: readonly string[], leftOut: (rel: string) => boolean): LeftOutByDefault {
  const hit = files.filter(leftOut);
  return { ...rule, count: hit.length, unit: 'files', ...(hit.length ? { examples: examplesOf(hit) } : {}) };
}

/**
 * A cap on how many results are kept. `total` is how many the tool reported, `kept` how many became
 * findings. null when nothing was cut: a cap that did not bite left nothing out.
 */
export function leftOutByCap(rule: Rule, total: number, kept: number, unit = 'findings'): LeftOutByDefault | null {
  if (!(total > kept)) return null;
  return { ...rule, count: total - kept, unit };
}

/** A rule whose effect was counted some other way (the tool's own report, a second run). */
export function leftOutCounted(rule: Rule, count: number, unit: string, examples: readonly string[] = []): LeftOutByDefault {
  return { ...rule, count, unit, ...(examples.length ? { examples: examplesOf(examples) } : {}) };
}

/** A rule whose effect cannot be measured in this scan. `rule.what` must say that it is not counted. */
export function leftOutUncounted(rule: Rule, unit: string): LeftOutByDefault {
  // A kind describes a number; there is none.
  const { countKind: _kind, ...text } = rule;
  return { ...text, count: null, unit };
}

/** The entries that are there (helpers return null for a cap that did not bite), or undefined when none. */
export function leftOutList(...entries: Array<LeftOutByDefault | null | undefined>): LeftOutByDefault[] | undefined {
  const list = entries.filter((e): e is LeftOutByDefault => !!e);
  return list.length ? list : undefined;
}

/** The mark a default rule leaves on a finding it sets aside (`metadata.defaultExclusion`). */
export interface DefaultExclusion {
  /** Stable id, `<scanner>.<rule>`. */
  rule: string;
  /** Why the default sets this finding aside. */
  why: string;
  /** Where the rule lives (see LeftOutByDefault.source). */
  source: string;
}

/** The name of the mark in a finding's metadata. */
export const DEFAULT_EXCLUSION_FIELD = 'defaultExclusion';
/** How a default exclusion's `dismissed_reason` starts; the rest is `<rule>: <why> (<source>)`. */
export const DEFAULT_EXCLUSION_REASON_PREFIX = '[Auto] Default exclusion ';

/** `finding`, marked as set aside by a default rule. It is still returned and stored. */
export function withDefaultExclusion(finding: NormalizedFinding, exclusion: DefaultExclusion): NormalizedFinding {
  return { ...finding, metadata: { ...finding.metadata, [DEFAULT_EXCLUSION_FIELD]: { rule: exclusion.rule, why: exclusion.why, source: exclusion.source } } };
}

/** The default exclusion a finding carries, or null. A malformed mark is not one. */
export function defaultExclusionOf(finding: Pick<NormalizedFinding, 'metadata'>): DefaultExclusion | null {
  const v = (finding.metadata as Record<string, unknown> | undefined)?.[DEFAULT_EXCLUSION_FIELD] as Partial<DefaultExclusion> | undefined;
  if (!v || typeof v !== 'object') return null;
  if (typeof v.rule !== 'string' || !v.rule || typeof v.why !== 'string' || !v.why || typeof v.source !== 'string' || !v.source) return null;
  return { rule: v.rule, why: v.why, source: v.source };
}

/** The `dismissed_reason` stored for a finding a default rule set aside. */
export function defaultExclusionReason(exclusion: DefaultExclusion): string {
  return `${DEFAULT_EXCLUSION_REASON_PREFIX}${exclusion.rule}: ${exclusion.why} (${exclusion.source})`;
}
