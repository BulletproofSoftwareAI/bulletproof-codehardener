/**
 * MEASUREMENT, not an endorsement (2026-11-15, vitest 4.1.10, node 26.10.0):
 * what the dataflow auto-suppression in finding-enrichment.ts actually sets
 * aside. Item 8c of "nothing hidden" asks for the measurement and an open
 * question, not a redesign; these tests pin the behaviour as measured at
 * c23d735 so that any change to it is a visible, deliberate one.
 *
 * The chain, all real code here: traceDataFlows (CA-005, dataflow-tracer.ts) on
 * a fixture checkout -> enrichFinding -> shouldAutoSuppress, whose reason the
 * queue stores as `false_positive` with `[Auto] Dataflow analysis confirms input
 * is sanitized: ...` (scan.queue.ts, at insert).
 *
 * What was measured:
 *  1. "Sanitized" means one of the words escape|sanitize|encode|clean|strip|...
 *     appears anywhere in the text between the source and the sink: a comment
 *     saying the input still needs escaping marks a string-concatenated SQL
 *     query as sanitized, and the SQL-injection finding on it is dismissed.
 *  2. Any finding within ±5 lines of such a sink is dismissed, whatever its rule.
 *  3. A sanitized flow wins over an unsanitized tainted flow at the same sink.
 *  4. The file match is a bare string suffix: a sink in `app.js` matches a
 *     finding in `lib/webapp.js`.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { traceDataFlows } from '../test-generator/code-analyzer/dataflow-tracer.js';
import { enrichFinding, shouldAutoSuppress } from './finding-enrichment.js';
import type { CodeAnalysisResult, DataFlow } from '../test-generator/types.js';
import type { NormalizedFinding } from '../../types/index.js';
import type { ReachabilityResult } from './reachability.js';

// Line numbers matter: the sink is on line 6.
const APP_JS = [
  "const express = require('express');",            // 1
  'const app = express();',                         // 2
  "app.get('/user', (req, res) => {",               // 3
  '  const id = req.query.id;',                     // 4
  '  // TODO: escape this before release',          // 5
  "  db.query('SELECT * FROM users WHERE id = ' + id);", // 6
  '  res.send(id);',                                // 7
  '});',                                            // 8
  '',                                               // 9
  '',                                               // 10
  '// unrelated code five lines below the sink',    // 11
  '',                                               // 12
].join('\n');

let base: string;
let flows: DataFlow[];

beforeAll(async () => {
  base = mkdtempSync(path.join(tmpdir(), 'ch-dataflow-proximity-'));
  mkdirSync(path.join(base, 'lib'), { recursive: true });
  writeFileSync(path.join(base, 'app.js'), `${APP_JS}\n`);
  flows = await traceDataFlows(base);
});
afterAll(() => { if (base) rmSync(base, { recursive: true, force: true }); });

const reach: ReachabilityResult = { reachableFiles: new Set(), entryPointMap: new Map(), complete: false };

function finding(filePath: string, lineNumber: number, ruleId: string, title: string): NormalizedFinding {
  return {
    ruleId, title, description: title, severity: 'high', filePath, lineNumber, columnNumber: null,
    codeSnippet: null, cweId: null, owaspCategory: null, fixAvailable: false, fixDescription: null, metadata: {},
  } as NormalizedFinding;
}

function verdict(f: NormalizedFinding, dataFlows: DataFlow[] = flows) {
  const analysis = { dataFlows, authPatterns: [], endpoints: [] } as unknown as CodeAnalysisResult;
  return shouldAutoSuppress(enrichFinding(f, 'semgrep', analysis, reach));
}

describe('what the dataflow match covers, as measured: it annotates a finding and never dismisses it', () => {
  it('the tracer calls the db.query flow sanitized because a comment between source and sink says "escape"', () => {
    const dbFlow = flows.find((f) => f.sink.type === 'db' && f.sink.line === 6);
    expect(dbFlow, JSON.stringify(flows.map((f) => [f.sink.type, f.sink.line, f.sanitized]))).toBeDefined();
    expect(dbFlow!.source.line).toBe(4);
    expect(dbFlow!.sanitized).toBe(true);
  });

  it('so the SQL-injection finding on that string-concatenated query is dismissed as sanitized', () => {
    const v = verdict(finding('app.js', 6, 'javascript.express.sqli', 'SQL injection'));
    // Until the owner's ruling of 2026-11-15 this was `suppress: true` (the finding was dismissed).
    expect(v.suppress).toBe(false);
    expect(v.reason).toBeUndefined();
    expect(v.note).toBe('Dataflow analysis saw sanitization near this finding (Dataflow from user_input at app.js:4 passes through sanitization before reaching sink at line 6); it was NOT dismissed for that: review it');
  });

  it('any finding within 5 lines of the sink is dismissed too, whatever its rule; 6 lines away is not', () => {
    expect(verdict(finding('app.js', 11, 'hardcoded-secret', 'Hard-coded credential'))).toMatchObject({ suppress: false, note: expect.stringContaining('NOT dismissed') });
    expect(verdict(finding('app.js', 1, 'any-rule', 'Anything'))).toMatchObject({ suppress: false, note: expect.stringContaining('NOT dismissed') });
    expect(verdict(finding('app.js', 12, 'hardcoded-secret', 'Hard-coded credential'))).toEqual({ suppress: false });
  });

  it('a sanitized flow wins over an unsanitized tainted flow reaching the same sink', () => {
    const sanitized = flows.find((f) => f.sink.line === 6 && f.sanitized)!;
    const tainted: DataFlow = { ...sanitized, id: 'tainted', sanitized: false, tainted: true, riskLevel: 'critical' };
    expect(verdict(finding('app.js', 6, 'sqli', 'SQL injection'), [tainted])).toEqual({ suppress: false });
    expect(verdict(finding('app.js', 6, 'sqli', 'SQL injection'), [tainted, sanitized])).toMatchObject({ suppress: false, note: expect.stringContaining('NOT dismissed') });
  });

  it('the file match is a string suffix: a sink in app.js dismisses a finding in lib/webapp.js', () => {
    expect(verdict(finding('lib/webapp.js', 6, 'sqli', 'SQL injection'))).toMatchObject({ suppress: false, note: expect.stringContaining('NOT dismissed') });
    expect(verdict(finding('lib/other.js', 6, 'sqli', 'SQL injection'))).toEqual({ suppress: false });
  });
});
