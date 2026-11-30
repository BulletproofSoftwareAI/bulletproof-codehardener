import { describe, it, expect } from 'vitest';
import { readModelAnchors, formatAnchorLocation, GENERIC_CWE_PROSE_LABEL } from './finding-anchors.js';
import {
  parseFindings,
  toNormalizedFindings,
  extractCitationAnchors,
  extractDataflowSteps,
} from '../scanners/llm-vuln-scan.js';

/**
 * REQ-SB-052 — "A multi-file citation chain MUST survive parsing and persistence:
 * every `file:line` in the chain and each link's stated contribution MUST reach
 * the `Finding` record and be rendered in the reports."
 *
 * `sarif-generator.test.ts` proves the RENDER half against a stored fixture. This
 * file proves the two halves that fixture assumes:
 *
 *   1. THE ORIGIN. Model bytes → `parseFindings` → `toNormalizedFindings` →
 *      `metadata.citationChain`. Without this the render arms are testing a shape
 *      nothing in production ever writes.
 *   2. THE READER. `readModelAnchors` is the single point all three surfaces go
 *      through, so its tolerance for a hostile or absent metadata row is the
 *      tolerance of every one of them.
 */

describe('REQ-SB-052 origin — the chain is recovered from what the model actually emits', () => {
  it('extracts every file:line the model cited, with each one\'s stated contribution', () => {
    // Shaped exactly as CROSS_ARTIFACT_DIRECTIVE asks for: "cite EVERY file:line
    // in the chain and state what each contributes."
    const prose = [
      'The composition is the bug, not any single file.',
      'docker-compose.yml:14 publishes 8080 with no AUTH_REQUIRED set.',
      'docker/entrypoint.sh:7 starts the server without supplying it either.',
      'src/api/middleware/auth.ts:31 then reads process.env.AUTH_REQUIRED as falsy and returns next().',
      'Dockerfile:22 bakes the same default into the image.',
    ].join(' ');

    const anchors = extractCitationAnchors(prose, 'src/api/middleware/auth.ts', 31);

    // The primary anchor is excluded — it is already `locations[0]`, and
    // repeating it would claim the model cited two sites when it cited one.
    expect(anchors.map((a) => `${a.file}:${a.line}`)).toEqual([
      'docker-compose.yml:14',
      'docker/entrypoint.sh:7',
      'Dockerfile:22',
    ]);

    // The contribution — the half of the citation a bare path cannot carry.
    expect(anchors[0].contribution).toBe('publishes 8080 with no AUTH_REQUIRED set');
    expect(anchors[1].contribution).toBe('starts the server without supplying it either');
    expect(anchors[2].contribution).toBe('bakes the same default into the image');
  });

  it('recognises the extensionless deployment artifacts the directive names', () => {
    // Dockerfile / Makefile / Procfile have no extension, and they are precisely
    // the files the cross-artifact directive tells the model to read. An
    // extension-only path pattern would be blind to the composition findings the
    // directive exists to elicit.
    const anchors = extractCitationAnchors(
      'Makefile:9 runs it as root; Procfile:2 repeats it; deploy/Dockerfile.prod:4 does too.',
      null,
      null,
    );
    expect(anchors.map((a) => a.file)).toEqual([
      'Makefile', 'Procfile', 'deploy/Dockerfile.prod',
    ]);
  });

  it('accepts the `path line N` phrasing the OUTPUT contract also produces', () => {
    const anchors = extractCitationAnchors('See src/db/query.ts line 88 for the sink.', null, null);
    expect(anchors).toHaveLength(1);
    expect(anchors[0]).toMatchObject({ file: 'src/db/query.ts', line: 88 });
  });

  it('applies REQ-SB-SEC-031 path confinement to chain links, not only to the primary', () => {
    // A chain link is model-authored text bound for a JSONB column and three
    // report surfaces. It gets `sanitizeFindingPath`, the same control the
    // primary anchor gets — an absolute path or a `..` segment is DROPPED.
    const anchors = extractCitationAnchors(
      '/etc/passwd:1 is readable and ../../other-repo/src/x.ts:4 is imported, while src/ok.ts:2 is fine.',
      null,
      null,
    );
    expect(anchors.map((a) => a.file)).toEqual(['src/ok.ts']);
  });

  it('yields NOTHING rather than a wrong anchor when there is no citation', () => {
    expect(extractCitationAnchors('The auth check is missing entirely.', null, null)).toEqual([]);
    expect(extractCitationAnchors('', null, null)).toEqual([]);
  });

  it('extracts arrow-notated dataflow, and only arrow-notated dataflow', () => {
    expect(extractDataflowSteps('Flow: req.query.id -> buildQuery() -> db.raw().'))
      .toEqual(['Flow: req.query.id', 'buildQuery()', 'db.raw()']);
    // Prose with no arrow yields nothing — an inferred flow would be this
    // function's claim, not the analyzer's.
    expect(extractDataflowSteps('User input reaches the query builder and then the driver.'))
      .toEqual([]);
  });

  it('END TO END: model bytes reach metadata.citationChain through the real producers', () => {
    const modelOutput = `<finding>
<id>F-01</id>
<file>src/api/middleware/auth.ts</file>
<line>31</line>
<category>auth-bypass</category>
<severity>CRITICAL</severity>
<confidence>0.9</confidence>
<title>Unauthenticated caller reaches admin routes in the image as built</title>
<description>AUTH_REQUIRED is unset in the shipped image. docker-compose.yml:14 publishes the listener with no AUTH_REQUIRED. docker/entrypoint.sh:7 supplies no env either. The flow is unauthenticated request -> requireAuth() -> adminRouter.</description>
<exploit_scenario>An unauthenticated GET to /admin/export returns every user record.</exploit_scenario>
<recommendation>Fail closed when AUTH_REQUIRED is absent.</recommendation>
</finding>`;

    const raw = parseFindings(modelOutput);
    expect(raw).toHaveLength(1);

    const normalized = toNormalizedFindings(
      raw.map((r) => ({ ...r, confidenceReason: undefined })),
      ['auth'],
    );
    expect(normalized).toHaveLength(1);

    const metadata = normalized[0].metadata as Record<string, unknown>;
    const chain = metadata.citationChain as Array<{ file: string; line: number | null }>;

    // THE ROW'S NEGATIVE: pre-fix this finding persisted as `auth.ts:31` and
    // nothing else — "the shipped-prompt failure mode", which "MUST NOT pass".
    expect(normalized[0].filePath).toBe('src/api/middleware/auth.ts');
    expect(chain.map((a) => `${a.file}:${a.line}`)).toEqual([
      'docker-compose.yml:14',
      'docker/entrypoint.sh:7',
    ]);
    expect(metadata.dataflowSteps).toEqual([
      'The flow is unauthenticated request', 'requireAuth()', 'adminRouter',
    ]);

    // And the reader every surface uses sees all four anchors on the row the
    // producer would have written.
    const anchors = readModelAnchors({
      description: normalized[0].description,
      description_simple: 'Attackers can bypass authentication',
      metadata,
    });
    expect(anchors.narrative).toContain('AUTH_REQUIRED is unset in the shipped image.');
    expect(anchors.citationChain).toHaveLength(2);
    expect(anchors.dataflowSteps).toHaveLength(3);
    expect(anchors.evidence).toContain(
      'An unauthenticated GET to /admin/export returns every user record.',
    );
    expect(anchors.hasModelAnchors).toBe(true);
  });

  it('omits the metadata keys entirely when there is no chain', () => {
    // Absent, not `[]`. "The model cited one file" and "the extractor found
    // nothing" must not be the same row.
    const raw = parseFindings(`<finding>
<file>src/only.ts</file>
<line>3</line>
<category>xss</category>
<severity>LOW</severity>
<confidence>0.4</confidence>
<title>Reflected value</title>
<description>A value is echoed back without encoding.</description>
</finding>`);
    const normalized = toNormalizedFindings(raw.map((r) => ({ ...r, confidenceReason: undefined })), []);
    const metadata = normalized[0].metadata as Record<string, unknown>;

    expect('citationChain' in metadata).toBe(false);
    expect('dataflowSteps' in metadata).toBe(false);
  });
});

describe('REQ-SB-052 reader — readModelAnchors is the one read all three surfaces share', () => {
  it('labels the canned CWE paragraph as generic, and keeps it', () => {
    const anchors = readModelAnchors({
      description: 'The specific thing this analyzer found.',
      description_simple: 'This vulnerability (SQL Injection) allows attackers to...',
    });
    expect(anchors.narrative).toBe('The specific thing this analyzer found.');
    expect(anchors.genericCweProse).toBe('This vulnerability (SQL Injection) allows attackers to...');
    expect(GENERIC_CWE_PROSE_LABEL).toContain('boilerplate');
  });

  it('does NOT call the analyzer\'s own sentence boilerplate', () => {
    // `translator/plain-language.ts:145` returns the description unchanged when
    // it has no CWE mapping. Labelling that "generic" would be a false statement
    // about provenance — the reader must be able to tell the two apart.
    const anchors = readModelAnchors({
      description: 'Same text both columns.',
      description_simple: 'Same text both columns.',
    });
    expect(anchors.genericCweProse).toBeNull();
  });

  it('parses metadata whether the driver hands back JSONB or a string', () => {
    const metadata = { citationChain: [{ file: 'a.ts', line: 1, contribution: 'x' }] };
    const fromObject = readModelAnchors({ metadata });
    const fromString = readModelAnchors({ metadata: JSON.stringify(metadata) });
    expect(fromString).toEqual(fromObject);
    expect(fromObject.citationChain).toHaveLength(1);
  });

  it('never throws on an absent, malformed or hostile metadata row', () => {
    for (const metadata of [undefined, null, '', 'not json', '[]', 42, { citationChain: 'nope' }]) {
      const anchors = readModelAnchors({ metadata });
      expect(anchors.citationChain).toEqual([]);
      expect(anchors.dataflowSteps).toEqual([]);
      expect(anchors.evidence).toEqual([]);
    }
  });

  it('bounds a chain so one finding cannot denial-of-service the report generators', () => {
    const huge = Array.from({ length: 500 }, (_, i) => ({
      file: `src/f${i}.ts`, line: i + 1, contribution: 'x',
    }));
    const anchors = readModelAnchors({ metadata: { citationChain: huge } });
    expect(anchors.citationChain.length).toBeLessThanOrEqual(24);
  });

  it('drops a link with no usable path and deduplicates by file:line', () => {
    const anchors = readModelAnchors({
      metadata: {
        citationChain: [
          { file: '   ', line: 1, contribution: 'empty path' },
          { file: 'src/a.ts', line: 2, contribution: 'kept' },
          { file: 'src/a.ts', line: 2, contribution: 'dupe' },
          { file: 'src/a.ts', line: 3, contribution: 'different line, kept' },
          { file: 'src/b.ts', line: -5, contribution: 'bad line becomes null' },
        ],
      },
    });
    expect(anchors.citationChain).toEqual([
      { file: 'src/a.ts', line: 2, contribution: 'kept' },
      { file: 'src/a.ts', line: 3, contribution: 'different line, kept' },
      { file: 'src/b.ts', line: null, contribution: 'bad line becomes null' },
    ]);
    expect(formatAnchorLocation(anchors.citationChain[2])).toBe('src/b.ts');
    expect(formatAnchorLocation(anchors.citationChain[0])).toBe('src/a.ts:2');
  });

  it('reports hasModelAnchors=false for a row that carries none', () => {
    expect(readModelAnchors({}).hasModelAnchors).toBe(false);
    expect(readModelAnchors({ description: '   ' }).hasModelAnchors).toBe(false);
  });
});

/**
 * THE CROSS-PACKAGE CONTRACT.
 *
 * The dashboard is the third surface REQ-SB-052 names, and it has NO TEST RUNNER
 * AT ALL (INC-N handoff §C — that is item C's scope, not this one). So the
 * dashboard's `FindingModelAnchors` in `dashboard/src/types/index.ts` is a hand-
 * maintained mirror of the backend type, and nothing on the dashboard side can
 * catch it drifting.
 *
 * This arm is the substitute: it pins the exact key set the API serves. If a key
 * is added, renamed or removed on the backend without the mirror being updated in
 * the same change, this goes red and names the field. It cannot prove the
 * dashboard RENDERS them — only a runner over that package can, and that gap is
 * reported rather than papered over.
 */
describe('REQ-SB-052 — the shape the dashboard mirror must match', () => {
  it('serves exactly these six keys, in this shape', () => {
    const anchors = readModelAnchors({
      description: 'narrative',
      description_simple: 'canned',
      metadata: {
        citationChain: [{ file: 'a.ts', line: 1, contribution: 'c' }],
        dataflowSteps: ['a', 'b'],
        exploitScenario: 'e',
      },
    });

    expect(Object.keys(anchors).sort()).toEqual([
      'citationChain',
      'dataflowSteps',
      'evidence',
      'genericCweProse',
      'hasModelAnchors',
      'narrative',
    ]);
    expect(Object.keys(anchors.citationChain[0]).sort())
      .toEqual(['contribution', 'file', 'line']);
    expect(typeof anchors.hasModelAnchors).toBe('boolean');
    expect(Array.isArray(anchors.evidence)).toBe(true);
  });
});
