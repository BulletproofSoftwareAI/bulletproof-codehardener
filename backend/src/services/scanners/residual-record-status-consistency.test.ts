/**
 * A residual-risk record may not disagree with itself about whether it is signed.
 *
 * WHY THIS EXISTS
 * ---------------
 * `docs/security/residual-risks/README.md` rule 2 makes the status field load-bearing:
 * *"Unsigned records are drafts. A drafted record with no signature satisfies nothing."*
 * That rule only works if a record states ONE status. On 2026-08-11 a reconciliation
 * pass found six records asserting two at once — four carried an operator signature
 * (name, date, and `[x] yes`) under a header still reading `DRAFT — UNSIGNED`, while the
 * README index listed them as accepted.
 *
 * That is not a cosmetic drift. Every consumer of these records reads a DIFFERENT one of
 * the three places: a reader opening the file sees the header, a reader scanning the
 * directory sees the index, and a test asserting a disposition is really accepted greps
 * the signature block (`bridge-static-clauses.test.ts:141` does exactly that). Three
 * sources, three answers, and the requirement reports closed or open depending on which
 * one you happened to read.
 *
 * WHAT IS AUTHORITATIVE
 * ---------------------
 * The SIGNATURE BLOCK. It is the artifact a human actually filled in; the header and the
 * index are both transcriptions of it. So this suite does not ask "is the header right" —
 * it asks whether all three AGREE, and reports the signature block as the tiebreak.
 *
 * THE SELF-REFERENCE TRAP
 * -----------------------
 * This repository has been bitten three times by detectors that flag their own source
 * (see `bridge-static-clauses.test.ts:67-72` and the INC-N commit message). Two structural
 * choices avoid it here rather than by exemption:
 *
 *   1. The scanned set is markdown records in ONE directory, matched by filename. This
 *      file is TypeScript and lives elsewhere, so it cannot be its own subject — T-R5
 *      asserts that mechanically instead of assuming it.
 *   2. The negative controls are SYNTHETIC IN-MEMORY strings, never fixture files written
 *      into the records directory. A deliberately-inconsistent record on disk would be
 *      indistinguishable from the drift this suite exists to catch, and would be found by
 *      the T-R1 walk.
 *
 * The literals below are also kept clear of the two repository-wide walks that cover
 * `backend/src` (`inc-a-claude-exec-containment.test.ts`, `bridge-static-clauses.test.ts`):
 * this file spawns nothing, names no binary, and contains no CLI flag.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

/** From `backend/src/services/scanners/`, four levels up is the repo root.
 *  Same derivation as `inc-a-claude-exec-containment.test.ts:52`. */
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const RECORDS_DIR = path.join(REPO_ROOT, 'docs/security/residual-risks');

/**
 * EVERY markdown file in this directory except the convention/index itself is a record.
 *
 * The first draft of this suite matched `REQ-SB-*.md` / `NFR-SB-*.md` only. That glob was
 * WRONG, and wrong in the exact way this suite exists to catch: `C7-inc-l-a-gate.md`
 * carried the identical defect — a `DRAFT — UNSIGNED` header over a filled signature block
 * and a `GATE PASSED` index row — and sat outside the pattern, so a green suite would have
 * certified a directory that still contained the drift.
 *
 * So membership is now by LOCATION, not by name shape. A record dropped into this
 * directory is covered the day it lands rather than the day someone remembers to teach a
 * regex about its prefix. `README.md` is excluded because it is the convention and the
 * index — the thing records are checked AGAINST, not a record itself.
 *
 * WHY ONE ASSERTION COVERS BOTH FAMILIES HONESTLY. A gate record and a requirement record
 * use different disposition VOCABULARY — `GATE PASSED` versus `ACCEPTED`, `NOT APPLICABLE`
 * or `SPLIT` — but this suite never asserts the disposition noun. It asserts only that the
 * three sources agree on SIGNED-vs-UNSIGNED and on the signer and date, and both families
 * express those identically: a `**Status**:` header, an `## Operator signature` section
 * with a fenced Name/Date/Accepted block, and an index row. Forcing a shared vocabulary
 * would have been dishonest; asserting the shared STRUCTURE is not. Verified against the
 * pre-correction bytes of all seven records before this glob was widened.
 */
const isRecord = (filename: string) => filename.endsWith('.md') && filename !== 'README.md';

/** `Product Owner, 2026-08-11` — a signer and an ISO date, in either a header or an index
 *  cell. `[A-Z][a-z]+` for each name part is what keeps `ACCEPTED — ` from matching. */
const SIGNER_DATE = /([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+),\s*(\d{4}-\d{2}-\d{2})/;

/** The words that declare a record UNSIGNED, in either casing the directory uses. */
const DRAFT_WORDS = /\bDRAFT\b|\bUNSIGNED\b/i;

type SignState = 'signed' | 'unsigned' | 'malformed';

type Parsed = { state: SignState; signer?: string; date?: string; detail?: string };

const isBlankField = (v: string) => v === '' || /^_+$/.test(v);

// ─── the three sources ────────────────────────────────────────────────────────

/**
 * The SIGNATURE BLOCK — the authoritative source.
 *
 * A block is `signed` only when all three fields agree: a name, a date, and a ticked
 * `[x] yes`. A half-filled block is `malformed`, not "probably signed" — a signature with
 * no date is exactly the ambiguity a signature exists to remove.
 */
export function parseSignatureBlock(src: string): Parsed {
  const at = src.indexOf('## Operator signature');
  if (at === -1) return { state: 'malformed', detail: 'no `## Operator signature` section' };
  const tail = src.slice(at);

  const nameLine = /^Name:\s*(.*)$/m.exec(tail);
  const dateLine = /^Date:\s*(.*)$/m.exec(tail);
  const acceptedLine = /^Accepted:\s*(.*)$/m.exec(tail);
  if (!nameLine || !dateLine || !acceptedLine) {
    return { state: 'malformed', detail: 'signature block is missing Name/Date/Accepted' };
  }

  const signer = nameLine[1].trim();
  const date = dateLine[1].trim();
  const ticked = /\[x\]\s*yes/i.test(acceptedLine[1]);
  const filled = [!isBlankField(signer), !isBlankField(date), ticked];

  if (filled.every(Boolean)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return { state: 'malformed', detail: `signature date is not an ISO date: "${date}"` };
    }
    return { state: 'signed', signer, date };
  }
  if (filled.every((f) => !f)) return { state: 'unsigned' };
  return {
    state: 'malformed',
    detail: `signature block is partly filled (name=${filled[0]}, date=${filled[1]}, accepted=${filled[2]})`,
  };
}

/**
 * The HEADER status line, which may wrap across lines until the `**Drafted**` line.
 *
 * Only the FIRST SENTENCE is classified. The rest of the paragraph is prose about the
 * disposition — `-029` and `NFR-SB-S002` both continue into "not applicable to the adopted
 * design", and a whole-paragraph match cannot tell a status declaration from a narration
 * of one. The sentence boundary requires whitespace after the period so a version number
 * does not end it.
 */
export function parseHeaderStatus(src: string): Parsed {
  const lines = src.split('\n');
  const start = lines.findIndex((l) => l.startsWith('**Status**:'));
  if (start === -1) return { state: 'malformed', detail: 'no `**Status**:` header line' };

  const block: string[] = [];
  for (let i = start; i < lines.length; i++) {
    if (i > start && (lines[i].trim() === '' || lines[i].startsWith('**Drafted**'))) break;
    block.push(lines[i]);
  }
  const text = block.join(' ').replace(/^\*\*Status\*\*:\s*/, '');
  const end = /\.(?=\s|$)/.exec(text);
  const declaration = end ? text.slice(0, end.index) : text;

  return classify(declaration, 'header status');
}

/**
 * The README INDEX row for a record, located by its relative link so a renamed file
 * cannot quietly keep an index row pointing at nothing.
 */
export function parseIndexRow(readme: string, filename: string): Parsed {
  const row = readme
    .split('\n')
    .find((l) => l.startsWith('|') && l.includes(`](./${filename})`));
  if (!row) return { state: 'malformed', detail: `no README index row links ./${filename}` };

  const cells = row.split('|').map((c) => c.trim());
  const status = cells[cells.length - 2] ?? '';
  return classify(status, 'index row');
}

/** Shared classification: a declaration must say exactly one of the two things. */
function classify(declaration: string, what: string): Parsed {
  const signed = SIGNER_DATE.exec(declaration);
  const draft = DRAFT_WORDS.test(declaration);

  if (signed && draft) {
    return { state: 'malformed', detail: `${what} claims BOTH signed and draft: "${declaration}"` };
  }
  if (signed) return { state: 'signed', signer: signed[1], date: signed[2] };
  if (draft) return { state: 'unsigned' };
  return { state: 'malformed', detail: `${what} declares no status: "${declaration}"` };
}

// ─── the invariant ────────────────────────────────────────────────────────────

type Drift = { record: string; detail: string };

/**
 * All three sources must agree on the state, and — when signed — on WHO signed and WHEN.
 * The signature block is reported as the tiebreak because it is the artifact; the other
 * two are transcriptions of it.
 */
export function checkRecord(filename: string, source: string, readme: string): Drift[] {
  const sig = parseSignatureBlock(source);
  const header = parseHeaderStatus(source);
  const index = parseIndexRow(readme, filename);
  const drift: Drift[] = [];
  const add = (detail: string) => drift.push({ record: filename, detail });

  for (const [what, p] of [['signature block', sig], ['header', header], ['index', index]] as const) {
    if (p.state === 'malformed') add(`${what}: ${p.detail}`);
  }
  if (drift.length > 0) return drift;

  if (header.state !== sig.state) {
    add(`header says ${header.state} but the signature block is ${sig.state} (signature wins)`);
  }
  if (index.state !== sig.state) {
    add(`README index says ${index.state} but the signature block is ${sig.state} (signature wins)`);
  }
  if (sig.state === 'signed') {
    for (const [what, p] of [['header', header], ['index', index]] as const) {
      if (p.state !== 'signed') continue;
      if (p.signer !== sig.signer) add(`${what} names "${p.signer}", signature block names "${sig.signer}"`);
      if (p.date !== sig.date) add(`${what} dates ${p.date}, signature block dates ${sig.date}`);
    }
  }
  return drift;
}

const recordFilenames = () => readdirSync(RECORDS_DIR).filter(isRecord).sort();

const render = (d: Drift[]) => d.map((x) => `  ${x.record}  ${x.detail}`).join('\n');

// ─────────────────────────────────────────────────────────────────────────────
describe('residual-risk records — header, signature and index state one status', () => {
  const readme = readFileSync(path.join(RECORDS_DIR, 'README.md'), 'utf8');
  const files = recordFilenames();

  it('T-R1: every record agrees with itself and with the index', () => {
    const drift = files.flatMap((f) =>
      checkRecord(f, readFileSync(path.join(RECORDS_DIR, f), 'utf8'), readme),
    );
    expect(drift, `residual-record status drift:\n${render(drift)}`).toEqual([]);
  });

  it('T-R2: the walk actually found the records — the absence assertion is not vacuous', () => {
    // T-R1 is an absence assertion, and an absence assertion over an empty file list
    // passes forever while checking nothing.
    expect(files.length).toBeGreaterThanOrEqual(7);
    for (const required of [
      'REQ-SB-SEC-003.md',
      'REQ-SB-SEC-019.md',
      'NFR-SB-S002.md',
      // The GATE record. Pinned by name because it is the file the first draft's glob
      // missed: if it ever falls out of the scanned set again, this fails loudly rather
      // than the suite quietly narrowing to the families it already understood.
      'C7-inc-l-a-gate.md',
    ]) {
      expect(files, `${required} vanished from the records directory`).toContain(required);
    }
    // Both families are actually present, so T-R1 is exercising both conventions.
    expect(files.some((f) => /^(?:REQ-SB|NFR-SB)/.test(f)), 'no requirement record').toBe(true);
    expect(files.some((f) => !/^(?:REQ-SB|NFR-SB)/.test(f)), 'no gate record').toBe(true);
  });

  it('T-R3: BOTH states are exercised, so a one-sided detector cannot pass T-R1', () => {
    // If the detector only understood "signed" it would be green here and blind in
    // production. The original arm demanded an unsigned record ON DISK — which was
    // right while drafts always existed, and became a perverse incentive on
    // 2026-08-14 when the last three drafts were legitimately signed: a corpus rule
    // "at least one record must stay unsigned forever" would manufacture eternal
    // drafts to keep a test green. The unsigned-arm proof therefore comes from the
    // synthetic fixtures (the negative-control block below), which cannot be
    // signed away; the live corpus contributes whichever states it actually has.
    const states = files.map(
      (f) => parseSignatureBlock(readFileSync(path.join(RECORDS_DIR, f), 'utf8')).state,
    );
    expect(states, 'live records must parse to real states, never malformed')
      .not.toContain('malformed');
    expect(states, 'an all-draft corpus would leave the signed arm unproven live')
      .toContain('signed');
    // The unsigned arm, proven against fixtures the signing ceremony cannot remove.
    expect(parseSignatureBlock(synthetic({ header: DRAFT_HEADER, ...BLANK_FIELDS })).state)
      .toBe('unsigned');
    expect(parseSignatureBlock(synthetic({ header: SIGNED_HEADER, ...SIGNED_FIELDS })).state)
      .toBe('signed');
  });

  it('T-R4: every record parses from all three sources', () => {
    // Distinguishes "consistent" from "unreadable". A record whose header this parser
    // cannot find would otherwise be silently consistent-by-absence.
    for (const f of files) {
      const src = readFileSync(path.join(RECORDS_DIR, f), 'utf8');
      for (const [what, p] of [
        ['signature block', parseSignatureBlock(src)],
        ['header', parseHeaderStatus(src)],
        ['index', parseIndexRow(readme, f)],
      ] as const) {
        expect(p.state, `${f} — ${what}: ${p.detail ?? ''}`).not.toBe('malformed');
      }
    }
  });

  it('T-R5: this detector is not its own subject', () => {
    // The self-reference trap, asserted rather than assumed. The scanned set is markdown
    // in one directory; this file is TypeScript elsewhere. If the glob were ever widened
    // to source files, the synthetic negative controls below — which contain deliberately
    // inconsistent status text — would make this suite flag itself.
    expect(isRecord(path.basename(__filename))).toBe(false);
    expect(files.every((f) => f.endsWith('.md'))).toBe(true);
    expect(files).not.toContain('README.md');
  });
});

// ─── negative control ─────────────────────────────────────────────────────────
//
// A consistency check that has never gone red is indistinguishable from one that cannot.
// These fixtures are built IN MEMORY: written to the records directory they would be
// real drift, and T-R1 would correctly find them.

/** A record in whatever state the arguments describe. Mirrors the on-disk shape. */
function synthetic(opts: { header: string; name: string; date: string; ticked: boolean }): string {
  const blank = '________________________________';
  return [
    '# REQ-SB-SEC-999 — a fixture, not a record',
    '',
    `**Status**: ${opts.header}`,
    '**Drafted**: 2026-08-11 · **Requirement**: `REQ-SB-SEC-999`',
    '',
    '## Operator signature',
    '',
    '```',
    `Name:      ${opts.name || blank}`,
    '',
    `Date:      ${opts.date || blank}`,
    '',
    `Accepted:  [${opts.ticked ? 'x' : ' '}] yes    [ ] no`,
    '```',
    '',
  ].join('\n');
}

const SIGNED_FIELDS = { name: 'Ada Lovelace', date: '2026-08-11', ticked: true };
const BLANK_FIELDS = { name: '', date: '', ticked: false };
const DRAFT_HEADER = 'DRAFT — **UNSIGNED**. Unsigned means not accepted.';
const SIGNED_HEADER = '**ACCEPTED — Ada Lovelace, 2026-08-11**.';

/** The GATE vocabulary, which shares no disposition noun with the records above. */
const GATE_HEADER = '**GATE PASSED — Ada Lovelace, 2026-08-11**. Signed below.';
const GATE_DRAFT_HEADER = 'DRAFT — **UNSIGNED**. Unsigned means the gate is not passed.';

const INDEX = [
  '| Risk | Requirement | Status |',
  '|---|---|---|',
  '| [`REQ-SB-SEC-999`](./REQ-SB-SEC-999.md) | a fixture | **ACCEPTED — Ada Lovelace, 2026-08-11** |',
  '| [`REQ-SB-SEC-998`](./REQ-SB-SEC-998.md) | a fixture | **DRAFT — unsigned** |',
  '| [`C9-fixture-gate`](./C9-fixture-gate.md) | a fixture | **GATE PASSED — Ada Lovelace, 2026-08-11** |',
].join('\n');

describe('negative control — the detector fires on each way a record can disagree', () => {
  it('T-R6: a consistent SIGNED record produces no drift', () => {
    // Restraint. Without this, a detector hard-coded to `() => [drift]` passes every
    // arm below.
    const rec = synthetic({ header: SIGNED_HEADER, ...SIGNED_FIELDS });
    expect(checkRecord('REQ-SB-SEC-999.md', rec, INDEX)).toEqual([]);
  });

  it('T-R7: a consistent UNSIGNED record produces no drift', () => {
    const rec = synthetic({ header: DRAFT_HEADER, ...BLANK_FIELDS });
    expect(checkRecord('REQ-SB-SEC-998.md', rec, INDEX)).toEqual([]);
  });

  it('T-R8: the shipped defect — a DRAFT header over a filled signature block', () => {
    // This is byte-for-byte the shape the four signed records carried before this suite
    // existed: header `DRAFT — UNSIGNED`, signature filled, index accepted.
    const rec = synthetic({ header: DRAFT_HEADER, ...SIGNED_FIELDS });
    const drift = checkRecord('REQ-SB-SEC-999.md', rec, INDEX);
    expect(drift.length).toBeGreaterThan(0);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(
      /header says unsigned but the signature block is signed/,
    );
  });

  it('T-R9: the inverse — a signed header over an EMPTY signature block', () => {
    // The more dangerous direction: it claims an acceptance no human gave.
    const rec = synthetic({ header: SIGNED_HEADER, ...BLANK_FIELDS });
    const drift = checkRecord('REQ-SB-SEC-998.md', rec, INDEX);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(
      /header says signed but the signature block is unsigned/,
    );
  });

  it('T-R10: the index disagreeing with a record that agrees with itself', () => {
    // Both in-file sources say unsigned; the index says accepted. Caught even though
    // the record is internally consistent — which is why the index is a third source
    // and not a derived view.
    const rec = synthetic({ header: DRAFT_HEADER, ...BLANK_FIELDS });
    const drift = checkRecord('REQ-SB-SEC-999.md', rec, INDEX);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(/README index says signed/);
  });

  it('T-R11: a half-filled signature block is MALFORMED, not "probably signed"', () => {
    const rec = synthetic({ header: SIGNED_HEADER, name: 'Ada Lovelace', date: '', ticked: true });
    const drift = checkRecord('REQ-SB-SEC-999.md', rec, INDEX);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(/partly filled/);
  });

  it('T-R12: a signature transcribed under the wrong name or date is drift', () => {
    const rec = synthetic({ header: '**ACCEPTED — Grace Hopper, 2026-01-02**.', ...SIGNED_FIELDS });
    const details = checkRecord('REQ-SB-SEC-999.md', rec, INDEX).map((d) => d.detail).join('\n');
    expect(details).toMatch(/header names "Grace Hopper", signature block names "Ada Lovelace"/);
    expect(details).toMatch(/header dates 2026-01-02, signature block dates 2026-08-11/);
  });

  it('T-R13: a header claiming both statuses at once cannot pass as either', () => {
    // The literal failure mode: someone appends the new status without deleting the old.
    const rec = synthetic({
      header: 'DRAFT — **UNSIGNED**, now **ACCEPTED — Ada Lovelace, 2026-08-11**.',
      ...SIGNED_FIELDS,
    });
    const drift = checkRecord('REQ-SB-SEC-999.md', rec, INDEX);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(/claims BOTH signed and draft/);
  });

  it('T-R14: a record with no index row at all is drift, not a pass', () => {
    const rec = synthetic({ header: SIGNED_HEADER, ...SIGNED_FIELDS });
    const drift = checkRecord('REQ-SB-SEC-997.md', rec, INDEX);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(/no README index row links/);
  });

  it('T-R15: a consistent GATE record passes on its own vocabulary', () => {
    // `GATE PASSED` is not `ACCEPTED`, and the detector must not require it to be. If
    // this ever needs a special case, the "one assertion covers both families" claim
    // above has stopped being true and the suite should be split.
    const rec = synthetic({ header: GATE_HEADER, ...SIGNED_FIELDS });
    expect(checkRecord('C9-fixture-gate.md', rec, INDEX)).toEqual([]);
  });

  it('T-R16: the C7 shape — a stale DRAFT header on a signed GATE record', () => {
    // The defect the first draft of this suite could not see: this file matched neither
    // `REQ-SB-*` nor `NFR-SB-*`, so the glob skipped it while it carried exactly this.
    const rec = synthetic({ header: GATE_DRAFT_HEADER, ...SIGNED_FIELDS });
    const drift = checkRecord('C9-fixture-gate.md', rec, INDEX);
    expect(drift.map((d) => d.detail).join('\n')).toMatch(
      /header says unsigned but the signature block is signed/,
    );
  });
});
