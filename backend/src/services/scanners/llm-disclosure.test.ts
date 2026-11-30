/**
 * REQ-SB-073 — the disclosure text must match the implemented transport.
 *
 * WHAT THIS SUITE IS FOR. The requirement's acceptance criterion is a *doc test*:
 * "the described data flow matches the implemented transport". That is unusual
 * enough to be worth stating why it is mechanised rather than reviewed.
 *
 * The failure this prevents already happened, twice. (1) The five documentation
 * sites asserted "project source may be transmitted to Anthropic" for the whole
 * period in which two of four stages could not transmit anything at all — recorded
 * as inaccurate in operator ruling Q7 and left standing by explicit decision
 * (`docs/analysis/sec-041-disclosure-decision-2026-08-10.md`). (2) The same
 * sentence survived as a duplicated literal in `llm-threatmodel.ts` and
 * `llm-vuln-scan.ts` after `llm-triage`, `llm-patch` and `llm-verifier` had all
 * moved to transport-neutral phrasing. A privacy statement that no test reads is a
 * privacy statement that drifts.
 *
 * WHAT IT ASSERTS ON. The *shipped* string at each site — the SQL COMMENT value,
 * the `OPT_IN_HINT` constant, the prose file — never the surrounding commentary.
 * Explanatory comments are allowed, and required, to quote the superseded text in
 * order to explain what changed. Asserting on whole files would forbid exactly the
 * commentary that makes the correction legible.
 *
 * THE COUPLING ARMS are the ones that earn the requirement. Arms 1–3 only prove
 * the docs say something; §"transport" proves the code still does what they say.
 * If a later increment gives the bridge a tool protocol (the reading-(β) design
 * INC-Q's gate rejected and upheld), `runViaBridge` grows a tool surface, "no file
 * contents leave the container on the bridge path" silently becomes false, and
 * these arms fail — which is the point. Risk R20 in the completion plan is exactly
 * this drift; this is R20 made mechanical rather than remembered.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, lstatSync } from 'node:fs';
import path from 'node:path';

const REPO = path.resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(path.join(REPO, rel), 'utf8');

/**
 * The superseded claims, as literals. Both spellings shipped: the SQL/prose one
 * and the scanner-hint one.
 */
const SUPERSEDED = [
  /project source may be transmitted to Anthropic/i,
  /source code transmitted to Anthropic API/i,
  /transmits project source code to the Anthropic API/i,
  // Generalised, because the enumerated spellings were not the only ones that
  // shipped: the dashboard's `llm_not_opted_in` hint said "transmits source or
  // finding context to the Anthropic API", which none of the three literals
  // above can match. Any "transmits <something with source in it> to the
  // Anthropic API" is the same false claim — the shipped default transport is
  // the bridge, which reads no files and does not run under a product API key.
  /transmits[^.]{0,60}\bsource\b[^.]{0,60}to the Anthropic API/i,
];

const matchesSuperseded = (s: string): RegExp | undefined =>
  SUPERSEDED.find((re) => re.test(s));

/** Extract the value of `COMMENT ON COLUMN projects.llm_analysis_enabled`. */
function sqlComment(rel: string): string {
  const src = read(rel);
  const m = src.match(
    /COMMENT ON COLUMN projects\.llm_analysis_enabled IS '([^']*)'/,
  );
  if (!m) throw new Error(`no llm_analysis_enabled COMMENT found in ${rel}`);
  return m[1];
}

/** Extract the concatenated value of the `OPT_IN_HINT` constant. */
function optInHint(rel: string): string {
  const src = read(rel);
  const m = src.match(/const OPT_IN_HINT =\s*([\s\S]*?);\n/);
  if (!m) throw new Error(`no OPT_IN_HINT found in ${rel}`);
  return [...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]).join('');
}

/**
 * Extract the `skipHint` that follows a given `skipReason` literal. The fifth
 * stage (llm-verifier) states its opt-in disclosure inline in the coverage
 * object rather than in an `OPT_IN_HINT` constant, and a file with several
 * skipHints needs the one belonging to this reason, not the first one.
 */
function skipHintFor(rel: string, reason: string): string {
  const src = read(rel);
  const at = src.indexOf(`skipReason: '${reason}'`);
  if (at === -1) throw new Error(`no skipReason '${reason}' in ${rel}`);
  const m = src.slice(at).match(/skipHint:\s*((?:\s*'[^']*'\s*\+?)+)/);
  if (!m) throw new Error(`no skipHint after '${reason}' in ${rel}`);
  return [...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]).join('');
}

/** Extract one `GAP_REASONS` entry's `hint` value from the dashboard map. */
function gapReasonHint(rel: string, reason: string): string {
  const src = read(rel);
  const at = src.indexOf(`  ${reason}: {`);
  if (at === -1) throw new Error(`no GAP_REASONS entry '${reason}' in ${rel}`);
  const m = src.slice(at).match(/hint: '([^']*)'/);
  if (!m) throw new Error(`no hint on '${reason}' in ${rel}`);
  return m[1];
}

/** Extract one function body, `async function NAME` to the next column-0 brace. */
function functionBody(rel: string, name: string): string {
  const src = read(rel);
  const start = src.indexOf(`async function ${name}(`);
  if (start === -1) throw new Error(`${name} not found in ${rel}`);
  const end = src.indexOf('\n}', start);
  if (end === -1) throw new Error(`${name} body unterminated in ${rel}`);
  return src.slice(start, end);
}

describe('REQ-SB-073 — disclosure text', () => {
  /**
   * NON-VACUITY. Runs first and deliberately. Every other arm in this file is a
   * `not.toMatch`, and a `not.toMatch` against a regex that can no longer match
   * anything passes forever while asserting nothing. This arm holds the matcher
   * against the one place the superseded text is still, correctly, present — the
   * preserved line in applied migration 023 — so a refactor that breaks the
   * patterns fails here rather than turning the whole suite green and empty.
   */
  it('the superseded-claim matcher still matches the superseded claim', () => {
    expect(matchesSuperseded(sqlComment('postgres/migrations/023_llm_assurance_scanners.sql')))
      .toBeDefined();
  });

  /**
   * THE SELF-REFERENCE TRAP, asserted rather than assumed. `SUPERSEDED` spells
   * the banned wording in executable position, so this file matches its own
   * patterns — as the first assertion below proves. The repo's established
   * answer (residual-record-status-consistency.test.ts, T-R5) is to exclude the
   * harness BY NAME: every site is read from an explicit path literal, never a
   * glob, so widening coverage is a deliberate act and this file is on no list.
   * The inventory is derived from this file's own source rather than restated,
   * because a hand-copied inventory is one more thing that can drift.
   */
  it('this detector is not its own subject', () => {
    const self = readFileSync(__filename, 'utf8');
    const sites = [
      ...self.matchAll(
        /'((?:postgres|backend|dashboard|docs)\/[^']*|CLAUDE\.md|SECURITY\.md|docker-compose\.yml)'/g,
      ),
    ].map((m) => m[1]);
    expect(matchesSuperseded(self)).toBeDefined();
    expect(sites.length).toBeGreaterThan(8);
    expect(sites).not.toContain(path.relative(REPO, __filename));
  });

  describe('shipped SQL comments', () => {
    it('init.sql describes the transport, not the superseded claim', () => {
      const c = sqlComment('postgres/init.sql');
      expect(matchesSuperseded(c)).toBeUndefined();
      expect(c).toMatch(/REQ-SB-073/);
      expect(c).toMatch(/bridge transport is single-shot with no file tools/i);
    });

    it('migration 025 re-issues the identical corrected comment', () => {
      // Identical, not merely similar: a fresh database takes init.sql and a
      // migrated one takes 025. If these two drift, the text an operator reads
      // from `\d+ projects` depends on how their database was built.
      expect(sqlComment('postgres/migrations/025_llm_disclosure_correction.sql'))
        .toBe(sqlComment('postgres/init.sql'));
    });

    it('migration 023 keeps its applied text, marked superseded', () => {
      // The inverse assertion. Rewriting an applied migration to make this suite
      // pass would leave every already-migrated database holding text the file no
      // longer contains, which is a worse defect than the stale line.
      const src = read('postgres/migrations/023_llm_assurance_scanners.sql');
      expect(src).toMatch(/SUPERSEDED BY MIGRATION 025/);
      expect(matchesSuperseded(sqlComment('postgres/migrations/023_llm_assurance_scanners.sql')))
        .toBeDefined();
    });
  });

  describe('shipped scanner opt-in hints', () => {
    const stages = [
      'llm-threatmodel.ts',
      'llm-vuln-scan.ts',
      'llm-triage.ts',
      'llm-patch.ts',
    ];

    it.each(stages)('%s hint names the transport, not the API', (file) => {
      const hint = optInHint(`backend/src/services/scanners/${file}`);
      expect(matchesSuperseded(hint)).toBeUndefined();
      expect(hint).toMatch(/LLM transport/);
      expect(hint).toMatch(/projects\.llm_analysis_enabled/);
    });

    it('llm-verifier.ts — the fifth stage — states the same thing inline', () => {
      // Absent from `stages` because its disclosure is not an OPT_IN_HINT
      // constant, which is precisely how it escaped the list: the extractor
      // shaped the site inventory instead of the inventory shaping the
      // extractor. It ships the same opt-out hint to the same UI and is held
      // to the same wording.
      const hint = skipHintFor(
        'backend/src/services/scanners/llm-verifier.ts', 'llm_not_opted_in',
      );
      expect(matchesSuperseded(hint)).toBeUndefined();
      expect(hint).toMatch(/LLM transport/);
      expect(hint).toMatch(/projects\.llm_analysis_enabled/);
    });
  });

  describe('shipped dashboard text', () => {
    // The site the first version of this suite missed entirely. `llm_not_opted_in`
    // is rendered live (settingsAction: true), so an operator reads it on every
    // scan whose LLM stages were skipped — the highest-traffic disclosure of the
    // five, and the last one still asserting transmission to the Anthropic API.
    const SCAN_PAGE = 'dashboard/src/app/scans/[id]/page.tsx';

    it('the llm_not_opted_in gap hint carries no superseded claim', () => {
      expect(matchesSuperseded(gapReasonHint(SCAN_PAGE, 'llm_not_opted_in')))
        .toBeUndefined();
    });

    it('the llm_not_opted_in gap hint distinguishes the two transports', () => {
      // Not "nothing is transmitted" either: the bridge path still transmits the
      // prompt — paths, line numbers, finding text — to Anthropic under the
      // host's credentials. What it does not transmit is file contents.
      const hint = gapReasonHint(SCAN_PAGE, 'llm_not_opted_in');
      expect(hint).toMatch(/LLM transport/);
      expect(hint).toMatch(/direct-API transport/);
      expect(hint).toMatch(/file contents/i);
    });
  });

  describe('prose disclosure sites', () => {
    const docs = [
      'CLAUDE.md',
      'SECURITY.md',
      'docs/architecture.md',
      'docs/SCANNER-OPTIMIZATION-GUIDE.md',
    ];

    it.each(docs)('%s carries no superseded claim', (doc) => {
      expect(matchesSuperseded(read(doc))).toBeUndefined();
    });

    it.each(docs)('%s describes both transports', (doc) => {
      const src = read(doc);
      expect(src).toMatch(/REQ-SB-073/);
      expect(src).toMatch(/bridge/i);
      expect(src).toMatch(/ANTHROPIC_API_KEY/);
    });

    it('SECURITY.md states the account egress occurs under', () => {
      // The disclosure most easily lost: egress on the shipped path is not under a
      // product API key, it is under the host operator's own Claude credentials.
      expect(read('SECURITY.md')).toMatch(/host operator's Claude credentials/i);
    });
  });

  describe('transport — the code the text describes', () => {
    const AGENT = 'backend/src/services/scanners/llm-agent.ts';

    it('the keyless bridge branch precedes the NoApiKeyError throw', () => {
      // The docs say a keyless (runner-only) configuration RUNS. Before INC-Q it threw
      // unconditionally, and the limit lived in a compose value instead of code.
      //
      // 0.2.2: the branch is no longer `if (!apiKey && await bridgeConfigured())`.
      // The transport comes from the one shared rule, and the runner branch is taken
      // on ITS answer, not on the absence of a key. The ordering this arm exists for
      // is unchanged: the runner branch is reached before the no-transport throw.
      const src = read(AGENT);
      const resolved = src.indexOf('const transport = await resolveLlmTransport();');
      const branch = src.indexOf("if (transport === 'runner') {");
      const thrown = src.indexOf('throw new NoApiKeyError()');
      expect(resolved).toBeGreaterThan(-1);
      expect(branch).toBeGreaterThan(resolved);
      expect(thrown).toBeGreaterThan(-1);
      expect(branch).toBeLessThan(thrown);
      // And the old key-first shortcut is gone, so the two callers cannot disagree.
      expect(src).not.toMatch(/!apiKey && await bridgeConfigured\(\)/);
    });

    it('runViaBridge grants the bridge no tool surface', () => {
      // Load-bearing for "no file contents leave the container on the bridge
      // path". That claim holds only because this transport is single-shot and
      // hands the model nothing to read with. A tool protocol added here makes the
      // shipped privacy statement false, so it must fail here first.
      expect(functionBody(AGENT, 'runViaBridge')).not.toMatch(/tools/i);
    });

    it('no stage embeds file contents in a prompt', () => {
      // The other half of the same claim. Every userPrompt the four stages build
      // is metadata and instructions; source reaches the model only through tool
      // results, which the bridge path does not produce. A stage that starts
      // inlining file contents would transmit source on BOTH transports and
      // invalidate the disclosure without touching llm-agent.ts.
      // Named per stage rather than pattern-matched. The first draft of this arm
      // globbed `build*Prompt` and found ZERO builders in llm-threatmodel.ts,
      // which assembles its prompt from `buildSeedContext` instead — the arm was
      // vacuous for the one stage that seeds the most context. Naming them means
      // a new builder has to be added here consciously.
      const builders: Record<string, string[]> = {
        'llm-threatmodel.ts': ['buildSeedContext'],
        'llm-vuln-scan.ts': ['buildReviewPrompt', 'buildConfidencePrompt'],
        'llm-triage.ts': ['buildVerifyPrompt'],
        'llm-patch.ts': ['buildPatchPrompt'],
      };

      for (const [file, names] of Object.entries(builders)) {
        const src = read(`backend/src/services/scanners/${file}`);
        for (const name of names) {
          const start = src.indexOf(`function ${name}(`);
          expect(start, `${name} missing from ${file}`).toBeGreaterThan(-1);
          const body = src.slice(start, src.indexOf('\n}', start));
          expect(body, `${name} reads the filesystem`)
            .not.toMatch(/readFile|readFileSync|fs\./);
        }
      }
    });

    it('docker-compose configures NO transport by default, and supplies no key of its own', () => {
      // 0.2.2 (owner decision): the operator chooses the transport, and the default
      // is neither. Through 0.2.1 this arm asserted an empty-string pin on the API-key
      // variable, which made an operator's own key unusable. What the disclosure needs
      // from the compose file is unchanged and is still asserted: a DEFAULT install
      // transmits nothing, because both values default to empty, and the direct-API
      // transport is reached only by an operator setting their own key.
      const compose = read('docker-compose.yml');
      const code = compose.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
      const keyLines = code.match(/ANTHROPIC_API_KEY:.*/g) ?? [];
      expect(keyLines.length).toBeGreaterThanOrEqual(2);
      for (const l of keyLines) expect(l.trim()).toMatch(/^ANTHROPIC_API_KEY: \$\{ANTHROPIC_API_KEY:-\}$/);
      const urlLines = code.match(/CLAUDE_BRIDGE_URL:.*/g) ?? [];
      expect(urlLines.length).toBeGreaterThanOrEqual(2);
      for (const l of urlLines) expect(l.trim()).toBe('CLAUDE_BRIDGE_URL: ${CLAUDE_BRIDGE_URL:-}');
    });
  });

  /**
   * THE DISCOVERY ARM — added 2026-08-14 (INC-N wave 2).
   *
   * Every arm above reads an explicit path literal. That is deliberate (see the
   * self-reference-trap note), but it is also exactly how this requirement was
   * refuted twice: the original suite enumerated 4 prose sites while the
   * dashboard shipped the claim, and "detectors narrow through what they
   * decline to look at" was the 2026-08-11 pass's named pattern. Enumeration
   * proves the KNOWN sites are right; nothing above notices a NEW surface
   * shipping the superseded wording.
   *
   * This arm is the complement: walk every shipped-surface file and assert the
   * superseded claim appears nowhere — after stripping code comments, because
   * commentary is allowed (and required) to quote the old text to explain the
   * change. Comments are stripped ONLY for code extensions; prose files (.md,
   * .yml) are shipped text in their entirety and are matched whole.
   *
   * The allowlist is two entries, each for a stated reason — not a growing
   * escape hatch. Growing it is a deliberate act that must name its reason here.
   */
  describe('repo-wide sweep — the superseded claim ships on no NEW surface', () => {
    /** Repo-relative roots that constitute the shipped surface. */
    const SWEEP_ROOTS = ['backend/src', 'dashboard/src', 'postgres'];
    const SWEEP_ROOT_FILES = ['CLAUDE.md', 'SECURITY.md', 'docker-compose.yml', 'README.md'];
    const SWEEP_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.sql', '.yml', '.yaml', '.md']);
    /** By repo-relative path, exactly — the SEC-014 'reports' lesson: basename
     *  matching silently widens an exclusion. */
    const SWEEP_ALLOWLIST = new Map<string, string>([
      // This harness spells the banned wording in executable position (the
      // SUPERSEDED patterns themselves and their explanatory header). The path
      // is SPLIT because the "this detector is not its own subject" arm derives
      // the site inventory from this file's own path literals — and this entry
      // is an EXCLUSION, not a site; a single literal here would count as one.
      ['backend/src/services/scanners/' + 'llm-disclosure.test.ts',
        'the detector is not its own subject'],
      // The applied migration keeps its historical text verbatim, marked
      // superseded — rewriting an applied migration is the worse defect (see
      // the "migration 023 keeps its applied text" arm above, which pins this).
      ['postgres/migrations/023_llm_assurance_scanners.sql',
        'frozen applied text, deliberately retained and marked superseded'],
    ]);

    /** Strip comments from code so commentary may quote the superseded text.
     *  `//` is recognised only at line start or after whitespace, so protocol
     *  separators (`http://`) in shipped strings survive. SQL strips `--` lines
     *  the same way, which leaves string literals — the shipped text — intact. */
    function stripComments(src: string, ext: string): string {
      if (ext === '.sql') return src.replace(/(^|\s)--.*$/gm, '$1');
      if (ext === '.md' || ext === '.yml' || ext === '.yaml') return src; // prose IS shipped text
      return src
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|\s)\/\/.*$/gm, '$1');
    }

    it('the stripper keeps shipped strings and drops commentary (negative controls)', () => {
      // Both directions, so a broken stripper cannot green the sweep by eating
      // string literals, and cannot red it by keeping comments.
      const claim = 'project source may be transmitted to Anthropic';
      expect(matchesSuperseded(stripComments(`const hint = '${claim}';`, '.ts'))).toBeDefined();
      expect(matchesSuperseded(stripComments(`// old text: ${claim}\nconst x = 1;`, '.ts'))).toBeUndefined();
      expect(matchesSuperseded(stripComments(`COMMENT ON COLUMN t.c IS '${claim}';`, '.sql'))).toBeDefined();
      expect(matchesSuperseded(stripComments(`-- old text: ${claim}\nSELECT 1;`, '.sql'))).toBeUndefined();
    });

    it('no shipped-surface file outside the allowlist carries the superseded claim', () => {
      const files: string[] = [];
      const walk = (rel: string): void => {
        const abs = path.join(REPO, rel);
        for (const name of readdirSync(abs)) {
          const childRel = `${rel}/${name}`;
          // lstat, not stat: the SEC-042 hostile fixture deliberately commits a
          // DANGLING out-of-root symlink (escape-to-ssh), and stat() follows the
          // link and throws ENOENT. A symlink is never a shipped text surface,
          // so skipping the link itself loses no sweep coverage.
          const st = lstatSync(path.join(REPO, childRel));
          if (st.isSymbolicLink()) continue;
          if (st.isDirectory()) {
            if (name === 'node_modules' || name === 'dist' || name === '.next') continue;
            walk(childRel);
          } else if (SWEEP_EXTS.has(path.extname(name))) {
            files.push(childRel);
          }
        }
      };
      for (const root of SWEEP_ROOTS) walk(root);
      files.push(...SWEEP_ROOT_FILES);

      // The corpus must be big enough to be a sweep, and must include the two
      // allowlisted files — an allowlist naming files the walk never reaches is
      // an exclusion that has silently stopped excluding anything real.
      expect(files.length).toBeGreaterThan(100);
      for (const allowed of SWEEP_ALLOWLIST.keys()) {
        expect(files, `allowlisted ${allowed} was not even walked`).toContain(allowed);
      }

      const offenders: string[] = [];
      for (const rel of files) {
        if (SWEEP_ALLOWLIST.has(rel)) continue;
        const hit = matchesSuperseded(stripComments(read(rel), path.extname(rel)));
        if (hit) offenders.push(`${rel} (${hit})`);
      }
      expect(
        offenders,
        'a shipped surface outside the allowlist carries the superseded disclosure claim',
      ).toEqual([]);
    });
  });
});
