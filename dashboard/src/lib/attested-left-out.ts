/**
 * Read the "left out by default" section of a signed attestation predicate.
 *
 * The predicate comes from the API as stored JSON; its shape depends on its
 * `type`. Only v3 (`https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3`, 0.2.2) carries
 * `leftOut`; v1 and v2 were signed before it existed and say nothing about it,
 * which the page must say rather than show an empty list. Anything that does
 * not narrow to the v3 shape is reported as unreadable, never as "nothing left
 * out".
 */
import type { AttestedLeftOut, AttestedLeftOutEntry, LeftOutCountKind } from '@/types';

export const PREDICATE_TYPES = {
  v1: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
  v2: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2',
  v3: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3',
} as const;

export type PredicateVersion = keyof typeof PREDICATE_TYPES | 'unknown';

export type AttestedLeftOutReading =
  | { version: 'v3'; leftOut: AttestedLeftOut }
  /** v1/v2: signed before the predicate carried the section. */
  | { version: 'v1' | 'v2'; leftOut: null }
  /** No predicate, an unknown type, or a v3 whose section does not read. */
  | { version: PredicateVersion; leftOut: null; unreadable: true };

const isStr = (v: unknown): v is string => typeof v === 'string';
const isCount = (v: unknown): v is number | null => v === null || (typeof v === 'number' && Number.isInteger(v) && v >= 0);
const COUNT_KINDS: readonly LeftOutCountKind[] = ['exact', 'lower-bound', 'partial', 'upper-bound'];
/** A signed kind: one of the kinds, `null` (not counted), or absent (signed before the kind was). */
const isKind = (v: unknown): v is LeftOutCountKind | null | undefined =>
  v === undefined || v === null || COUNT_KINDS.includes(v as LeftOutCountKind);

export function predicateVersionOf(predicate: unknown): PredicateVersion {
  const type = predicate && typeof predicate === 'object' ? (predicate as { type?: unknown }).type : undefined;
  for (const [version, value] of Object.entries(PREDICATE_TYPES)) if (type === value) return version as PredicateVersion;
  return 'unknown';
}

function narrowEntry(v: unknown): AttestedLeftOutEntry | null {
  if (!v || typeof v !== 'object') return null;
  const e = v as Record<string, unknown>;
  if (!isStr(e.scanner) || !isStr(e.rule) || !isStr(e.unit) || !isStr(e.source) || !isCount(e.count) || !isKind(e.countKind)) return null;
  return {
    scanner: e.scanner, rule: e.rule, count: e.count,
    ...(e.countKind !== undefined ? { countKind: e.countKind } : {}),
    unit: e.unit, source: e.source,
  };
}

/** The predicate's left-out section, or why there is none. */
export function readAttestedLeftOut(stored: unknown): AttestedLeftOutReading {
  // A JSON column can arrive as its text; read it the same way.
  let predicate = stored;
  if (typeof stored === 'string') {
    try { predicate = JSON.parse(stored); } catch { predicate = null; }
  }
  const version = predicateVersionOf(predicate);
  if (version === 'v1' || version === 'v2') return { version, leftOut: null };
  if (version !== 'v3') return { version, leftOut: null, unreadable: true };

  const raw = (predicate as { leftOut?: unknown }).leftOut;
  if (!raw || typeof raw !== 'object') return { version, leftOut: null, unreadable: true };
  const s = raw as Record<string, unknown>;
  if (typeof s.recorded !== 'boolean' || !Array.isArray(s.entries) || !Array.isArray(s.malformedDropped)
    || !(s.dismissedByDefaultRule === null || Array.isArray(s.dismissedByDefaultRule))) {
    return { version, leftOut: null, unreadable: true };
  }
  const entries = s.entries.map(narrowEntry);
  if (entries.some((e) => e === null)) return { version, leftOut: null, unreadable: true };
  const dropped = s.malformedDropped.filter((d): d is { scanner: string; entries: number } =>
    !!d && typeof d === 'object' && isStr((d as { scanner?: unknown }).scanner) && typeof (d as { entries?: unknown }).entries === 'number');
  const dismissed = s.dismissedByDefaultRule === null ? null : (s.dismissedByDefaultRule as unknown[]).filter(
    (d): d is { scanner: string; rule: string; findings: number } => !!d && typeof d === 'object'
      && isStr((d as { scanner?: unknown }).scanner) && isStr((d as { rule?: unknown }).rule)
      && typeof (d as { findings?: unknown }).findings === 'number');
  if (dropped.length !== s.malformedDropped.length || (dismissed && dismissed.length !== (s.dismissedByDefaultRule as unknown[]).length)) {
    return { version, leftOut: null, unreadable: true };
  }
  return {
    version,
    leftOut: { recorded: s.recorded, entries: entries as AttestedLeftOutEntry[], malformedDropped: dropped, dismissedByDefaultRule: dismissed },
  };
}
