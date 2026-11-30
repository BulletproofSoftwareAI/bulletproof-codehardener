/**
 * REQ-SB-SEC-035 — the four consent disclosures, and REQ-SB-SEC-036's
 * append-only claim about the code that writes the ledger.
 *
 * WHY THIS SUITE EXISTS, AND WHY IT LOOKS LIKE `llm-disclosure.test.ts`.
 * The row's acceptance is "text assertion test against the rendered consent
 * copy". The repo has been here before: REQ-SB-073's disclosure shipped WRONG at
 * five sites for the entire period in which the described transport did not
 * exist, and then survived as a duplicated literal at two more after the rest had
 * been corrected. The lesson recorded there — "a privacy statement that no test
 * reads is a privacy statement that drifts" — applies with more force here,
 * because this text is not describing a control, it IS the control: consent
 * obtained against inaccurate text is not consent (RULING SB-CISO-001 Part 5).
 *
 * THREE THINGS ARE PINNED:
 *   1. all four disclosures exist and say the four things the ruling names;
 *   2. the dashboard copy is BYTE-IDENTICAL to the backend copy, and SECURITY.md
 *      carries the same facts — the drift arm;
 *   3. no code in `backend/src` issues UPDATE or DELETE against `consent_events`,
 *      and the writable consent column is named in exactly one file — the
 *      append-only and W2 arms, which cannot be asserted from inside the
 *      application at runtime.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, lstatSync } from 'node:fs';
import path from 'node:path';

import {
  CONSENT_DISCLOSURE_VERSION,
  CONSENT_DISCLOSURES,
  DISCLOSURE_ACCOUNT,
  DISCLOSURE_DESTINATION,
  DISCLOSURE_REDACTION,
  DISCLOSURE_TRANSCRIPT,
} from './consent-disclosures.js';

const REPO = path.resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(path.join(REPO, rel), 'utf8');
/**
 * A file the sweep listed, read. consent-gate.test.ts writes a temporary fixture
 * into src and deletes it (__h2_fixture.ts), and test files run in parallel: a
 * file listed by backendSources() may be gone when it is read. A vanished file
 * holds no code to check; any other read error still fails the test.
 */
const sweepRead = (rel: string): string => {
  try { return read(rel); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return ''; throw e; }
};

/** The dashboard mirror, by explicit path — never a glob. */
const DASHBOARD_COPY = 'dashboard/src/lib/consent-disclosures.ts';
/** The module that must be the sole writer of consent. */
const WRITER = 'backend/src/services/consent/consent-events.ts';

/**
 * Extract an exported string constant's VALUE from a source file, joining the
 * `'a' + 'b'` continuation form the repo writes long literals in.
 *
 * Same technique as `llm-disclosure.test.ts`'s `optInHint`, and for the same
 * reason: asserting on the whole file would forbid the explanatory commentary
 * that makes the text legible, and would make the harness's own quotations of
 * the text into failures.
 */
function constantValue(rel: string, name: string): string {
  const src = read(rel);
  const at = src.indexOf(`export const ${name} =`);
  if (at === -1) throw new Error(`no exported ${name} in ${rel}`);
  const decl = src.slice(at, src.indexOf(';\n', at));
  const parts = [...decl.matchAll(/'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"/g)]
    .map((m) => (m[1] ?? m[2]).replace(/\\'/g, "'"));
  if (parts.length === 0) throw new Error(`${name} in ${rel} has no string parts`);
  return parts.join('');
}

/** Every `.ts`/`.tsx` file under `backend/src`, for the sweep arms. */
function backendSources(): string[] {
  const out: string[] = [];
  const walk = (rel: string): void => {
    for (const name of readdirSync(path.join(REPO, rel))) {
      const child = `${rel}/${name}`;
      // lstat, not stat: `__fixtures__/sec-042-hostile/` holds DELIBERATELY
      // dangling symlinks (they are the fixture — an escape-to-ssh probe), and
      // `stat` throws ENOENT on them. A sweep that dies on its own repo's
      // adversarial fixtures is a sweep that gets deleted.
      const st = lstatSync(path.join(REPO, child));
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (name === 'node_modules' || name === 'dist') continue;
        walk(child);
      } else if (st.isFile() && /\.tsx?$/.test(name)) {
        out.push(child);
      }
    }
  };
  walk('backend/src');
  return out;
}

/** Strip block and line comments so commentary may discuss what code may not do. */
function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|\s)\/\/.*$/gm, '$1');
}

describe('REQ-SB-SEC-035 — the four consent disclosures', () => {
  it('there are exactly four, in the order RULING SB-CISO-001 Part 5 names them', () => {
    // The count is asserted because the ruling enumerates four. A fifth added
    // without a decision, or a fourth quietly dropped, should be a failure here
    // rather than a diff nobody reads.
    expect(CONSENT_DISCLOSURES).toHaveLength(4);
    expect(CONSENT_DISCLOSURES[0]).toBe(DISCLOSURE_DESTINATION);
    expect(CONSENT_DISCLOSURES[1]).toBe(DISCLOSURE_ACCOUNT);
    expect(CONSENT_DISCLOSURES[2]).toBe(DISCLOSURE_TRANSCRIPT);
    expect(CONSENT_DISCLOSURES[3]).toBe(DISCLOSURE_REDACTION);
  });

  it('(1) names the egress destination, and both transports', () => {
    expect(DISCLOSURE_DESTINATION).toMatch(/Anthropic/);
    expect(DISCLOSURE_DESTINATION).toMatch(/bridge/i);
    expect(DISCLOSURE_DESTINATION).toMatch(/api\.anthropic\.com/);
    expect(DISCLOSURE_DESTINATION).toMatch(/ANTHROPIC_API_KEY/);
    // The asymmetry between the transports is the fact most easily lost: the
    // shipped default sends no file contents, the direct-API path sends them.
    expect(DISCLOSURE_DESTINATION).toMatch(/no file contents/i);
    expect(DISCLOSURE_DESTINATION).toMatch(/contents of every file the model reads/i);
  });

  it('(2) names the account the egress occurs under', () => {
    // The disclosure the previous increment came closest to losing entirely
    // (llm-disclosure.test.ts:248 pins the same fact in SECURITY.md): on the
    // shipped path this is NOT a product API key.
    expect(DISCLOSURE_ACCOUNT).toMatch(/host operator's own Claude credentials/i);
    expect(DISCLOSURE_ACCOUNT).toMatch(/not a Code Hardener product API key/i);
  });

  it('(3) states that a transcript containing source-derived content may persist', () => {
    // "MAY persist" is load-bearing and must not be softened to "does not".
    // `--no-session-persistence` (claude-bridge.mjs:810) and the session-reuse
    // flag ban (:174) landed AFTER RULING SB-CISO-001 was written, which makes it
    // tempting to drop this disclosure. It is not droppable: those are properties
    // of how this product invokes a CLI on a machine it does not own.
    expect(DISCLOSURE_TRANSCRIPT).toMatch(/may persist on the host/i);
    expect(DISCLOSURE_TRANSCRIPT).toMatch(/session persistence disabled/i);
    expect(DISCLOSURE_TRANSCRIPT).toMatch(/metadata only/i);
    expect(DISCLOSURE_TRANSCRIPT).toMatch(/machine we do not own/i);
    expect(DISCLOSURE_TRANSCRIPT).toMatch(/cannot delete it/i);
    // The inverse assertion — the absolute claim SECURITY.md used to make.
    expect(DISCLOSURE_TRANSCRIPT).not.toMatch(/no transcript is retained/i);
  });

  it('(4) states that redaction is best-effort and excludes model-visible content', () => {
    expect(DISCLOSURE_REDACTION).toMatch(/best-effort/i);
    expect(DISCLOSURE_REDACTION).toMatch(/does not apply to content the model reads directly/i);
    expect(DISCLOSURE_REDACTION).toMatch(/pattern-based/i);
  });

  it('no disclosure repeats the superseded REQ-SB-073 claim', () => {
    // The exact wording llm-disclosure.test.ts hunts. Consent text asserting
    // "transmits source to the Anthropic API" would describe the transport the
    // shipped stack does not use, and consent against a false description is not
    // consent.
    for (const d of CONSENT_DISCLOSURES) {
      expect(d).not.toMatch(/transmits[^.]{0,60}\bsource\b[^.]{0,60}to the Anthropic API/i);
    }
  });

  describe('the dashboard mirror does not drift', () => {
    const NAMES = [
      'DISCLOSURE_DESTINATION',
      'DISCLOSURE_ACCOUNT',
      'DISCLOSURE_TRANSCRIPT',
      'DISCLOSURE_REDACTION',
    ] as const;

    const BACKEND: Record<string, string> = {
      DISCLOSURE_DESTINATION,
      DISCLOSURE_ACCOUNT,
      DISCLOSURE_TRANSCRIPT,
      DISCLOSURE_REDACTION,
    };

    it('the extractor actually extracts (non-vacuity)', () => {
      // Every arm below compares an extracted string to an imported one. If the
      // extractor silently returned '' for both sides of a future refactor, the
      // comparisons would pass while asserting nothing. Anchor it against the
      // backend file, whose values this test imports directly.
      expect(constantValue('backend/src/services/consent/consent-disclosures.ts', 'DISCLOSURE_ACCOUNT'))
        .toBe(DISCLOSURE_ACCOUNT);
      expect(DISCLOSURE_ACCOUNT.length).toBeGreaterThan(100);
    });

    it.each(NAMES)('%s is byte-identical in the dashboard copy', (name) => {
      // Identical, not merely similar — the rule llm-disclosure.test.ts:157
      // established for init.sql vs migration 025. If these drift, the text a
      // user consents against depends on which surface they used.
      expect(constantValue(DASHBOARD_COPY, name)).toBe(BACKEND[name]);
    });

    it('the disclosure VERSION matches on both sides', () => {
      // A one-sided text edit that forgets the version stamps new wording with an
      // old version, silently reattributing past decisions to text nobody saw.
      expect(constantValue(DASHBOARD_COPY, 'CONSENT_DISCLOSURE_VERSION'))
        .toBe(CONSENT_DISCLOSURE_VERSION);
    });

    it('the wizard renders the list rather than enumerating it by hand', () => {
      // Rendering from CONSENT_DISCLOSURES is what makes "all four are shown"
      // structural. A surface that spelled three of them inline would satisfy
      // every arm above and still under-disclose.
      const page = read('dashboard/src/app/projects/new/page.tsx');
      expect(page).toMatch(/from '@\/lib\/consent-disclosures'/);
      expect(page).toMatch(/CONSENT_DISCLOSURES\.map/);
      // And the control itself is a radio pair with no pre-selection: a checkbox
      // would carry a default, which is the defect REQ-SB-SEC-034 removes.
      expect(page).toMatch(/useState<'granted' \| 'denied' \| null>\(null\)/);
      expect(page).toMatch(/type="radio"/);
    });
  });

  describe('SECURITY.md carries the same four facts', () => {
    it('the transcript sentence is corrected, not absolute', () => {
      const doc = read('SECURITY.md');
      // The over-claim this increment removed. It read "so no scan-derived
      // transcript is retained under the host $HOME" — a guarantee about a
      // machine the product does not own.
      expect(doc).not.toMatch(/no scan-derived transcript is retained under the\s+host/i);
      expect(doc).toMatch(/may\*{0,2} persist on the host/i);
      expect(doc).toMatch(/no scan-derived transcript is written by this product/i);
    });

    it('all four disclosures are present in prose', () => {
      const doc = read('SECURITY.md');
      expect(doc).toMatch(/REQ-SB-SEC-035/);
      expect(doc).toMatch(/api\.anthropic\.com/);
      expect(doc).toMatch(/host operator's own Claude credentials/i);
      expect(doc).toMatch(/best-effort/i);
      expect(doc).toMatch(/pattern-based/i);
    });
  });
});

describe('REQ-SB-SEC-036 — what the code may not do', () => {
  /**
   * THE APPEND-ONLY ARM.
   *
   * The database blocks UPDATE on `consent_events` with a trigger (migration
   * 027) and deliberately does NOT block DELETE, because a raising DELETE
   * trigger would abort the project-deletion cascade and turn an audit control
   * into an availability failure. Revoking the app role's DELETE grant is not
   * assertable from inside the application either — the app owns its own
   * connection.
   *
   * So the remaining half of "append-only" is a property of the CODE: it issues
   * neither UPDATE nor DELETE against this table. That is checkable by grep, and
   * a grep arm that runs on every commit is worth more than a convention.
   */
  it('no backend source issues UPDATE or DELETE against consent_events', () => {
    const offenders: string[] = [];
    for (const rel of backendSources()) {
      if (rel === 'backend/src/services/consent/consent-disclosures.test.ts') continue;
      const src = stripComments(sweepRead(rel));
      if (/UPDATE\s+consent_events/i.test(src)) offenders.push(`${rel} (UPDATE)`);
      if (/DELETE\s+FROM\s+consent_events/i.test(src)) offenders.push(`${rel} (DELETE)`);
    }
    expect(offenders, 'consent_events is append-only; the code must only INSERT').toEqual([]);
  });

  it('the sweep is non-vacuous', () => {
    // A corpus that stopped including real files would make the arm above pass
    // forever while asserting nothing — the failure mode llm-disclosure.test.ts
    // named "detectors narrow through what they decline to look at".
    const files = backendSources();
    expect(files.length).toBeGreaterThan(100);
    expect(files).toContain(WRITER);
    // And the detector still detects.
    expect(/UPDATE\s+consent_events/i.test('UPDATE consent_events SET x = 1')).toBe(true);
    expect(/DELETE\s+FROM\s+consent_events/i.test('DELETE FROM consent_events')).toBe(true);
  });

  /**
   * W2 — the write-side mirror of `consent-gate.ts`'s H1.
   *
   * `projects.llm_analysis_enabled` is a GENERATED column as of 027, so the ONLY
   * writable consent column is `llm_analysis_consent`. That is worth nothing if
   * six files name it: the guarantee "no consent changes without a ledger row"
   * holds exactly as long as every write goes through the one module that writes
   * the ledger in the same transaction.
   */
  it('the writable consent column is named in exactly one backend source file', () => {
    const naming = backendSources().filter((rel) => {
      if (rel.endsWith('.test.ts')) return false;
      return /llm_analysis_consent/.test(stripComments(sweepRead(rel)));
    });
    expect(naming, 'llm_analysis_consent must be written through consent-events.ts alone')
      .toEqual([WRITER]);
  });

  it('the generated boolean is never written by backend code', () => {
    // PostgreSQL would reject it, so this arm is about the error surfacing at
    // review time rather than as a 500 in production.
    const offenders = backendSources().filter((rel) => {
      if (rel.endsWith('.test.ts')) return false;
      const src = stripComments(sweepRead(rel));
      return /(SET|,)\s*llm_analysis_enabled\s*=/.test(src)
        || /INSERT INTO projects[^)]*llm_analysis_enabled/is.test(src);
    });
    expect(offenders, 'llm_analysis_enabled is GENERATED and cannot be written').toEqual([]);
  });
});
