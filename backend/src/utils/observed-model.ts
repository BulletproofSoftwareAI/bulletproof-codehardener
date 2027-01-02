/**
 * NFR-SB-O001. Collapse the model ids the transport reported back into the single
 * value `ScanEvidence.modelUsed` carries.
 *
 * `undefined` when nothing was observed — meaning NOT RECORDED. It is deliberately
 * never the configured model: the paths that observe nothing (a throw before any
 * response, a bridge older than the SEC-028 §4(d.2) model-only exception, an init
 * frame that named no model) are exactly the paths where the model that ran is
 * unknown, and naming the requested one there is the false record NFR-SB-O001
 * exists to remove.
 *
 * Two or more distinct ids are recorded as ALL of them, sorted and comma-joined,
 * rather than collapsed to one: picking one would name a model that part of the
 * calls did not use, and dropping to `undefined` would discard a real observation.
 * A stage that asks one model for its review and another for its scoring has two.
 */
export function observedModel(observed: ReadonlySet<string>): string | undefined {
  if (observed.size === 0) return undefined;
  return [...observed].sort().join(', ');
}

/** The evidence field for `observed`, and no field at all when nothing was observed. */
export function modelUsedEvidence(observed: ReadonlySet<string>): { modelUsed?: string } {
  const modelUsed = observedModel(observed);
  return modelUsed ? { modelUsed } : {};
}
