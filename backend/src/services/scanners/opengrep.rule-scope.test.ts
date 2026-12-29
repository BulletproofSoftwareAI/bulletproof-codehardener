/**
 * opengrep: a JavaScript/TypeScript rule's finding outside JS/TS files is set aside, and a Python
 * compatibility note is not a high security finding.
 *
 * 0.2.2 closure triage (CLOSURE.md, product defects 6 and 9): `detect-insecure-websocket` (registry pack
 * p/default, `languages: [regex]`, no `paths`) was reported in Markdown; `python37-compatibility-importlib2`
 * (registry severity ERROR) was reported high in a project declaring `requires-python >=3.12`. The rule ids
 * and severities are the registry's (semgrep.dev /c/p/default, fetched 2026-11-29); the report is shaped
 * like semgrep's JSON, as in opengrep.default-exclusions.test.ts.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const state = vi.hoisted(() => ({ stdout: '' as string }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, _args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    cb(null, file === 'semgrep' ? state.stdout : '', 'running 1 rules from 1 config\nRules:\n- opt.codehardener-rules.rules.a\n');
  },
}));
vi.mock('./sast-rules.js', async (original) => ({
  ...(await original<typeof import('./sast-rules.js')>()),
  checkBakedRules: () => ({ files: 1, rules: 1, version: 'v0' }), // the set itself: opengrep.baked-rules.test.ts
}));

import { runOpengrep, outsideRuleLanguage, isPythonCompatibilityNote } from './opengrep.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['opengrep'] } as ScanJobData;
const WS = 'javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket';
const EJS = 'javascript.express.security.audit.xss.ejs.explicit-unescape.template-explicit-unescape';
const COMPAT = 'python.lang.compatibility.python37.python37-compatibility-importlib2';
const hit = (check_id: string, p: string, severity = 'ERROR') => ({
  check_id, path: `/scan-target/${p}`, start: { line: 3, col: 1 }, end: { line: 3, col: 20 },
  extra: { message: 'm', severity, lines: 'x' },
});
const run = async (...results: ReturnType<typeof hit>[]) => {
  state.stdout = JSON.stringify({ results, errors: [], paths: { scanned: [] } });
  return runOpengrep(job);
};

describe('outsideRuleLanguage', () => {
  it.each([
    [WS, 'docs/API.md', true],
    [WS, 'README', true],
    [WS, 'notes.txt', true],
    [WS, 'src/client.ts', false],
    [WS, 'web/app.jsx', false],
    [WS, 'public/index.html', false],
    [EJS, 'views/page.ejs', false],
    ['typescript.react.security.audit.react-dangerouslysetinnerhtml.react-dangerouslysetinnerhtml', 'docs/x.md', true],
    ['python.django.security.audit.xss.template-translate-as-no-escape.template-translate-as-no-escape', 'templates/a.html', false],
    ['generic.secrets.security.detected-private-key.detected-private-key', 'docs/x.md', false],
  ])('%s in %s -> %s', (rule, p, outside) => {
    expect(outsideRuleLanguage(rule, p)).toBe(outside);
  });
});

describe('opengrep rule scope', () => {
  beforeEach(() => { state.stdout = ''; });

  it('a JS rule matching Markdown is set aside, marked and counted; the same rule in a .ts file stays open', async () => {
    const r = await run(hit(WS, 'docs/API.md'), hit(WS, 'src/socket.ts'));
    expect(r.findings.map((f) => [f.filePath, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['/scan-target/docs/API.md', 'opengrep.language-scope'],
      ['/scan-target/src/socket.ts', null],
    ]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'opengrep.language-scope')).toMatchObject({ count: 1, unit: 'findings', examples: ['docs/API.md'] });
  });

  it('a Python compatibility note is stored at info with the tool\'s severity kept; a security rule keeps high', async () => {
    expect(isPythonCompatibilityNote(COMPAT)).toBe(true);
    const r = await run(hit(COMPAT, 'src/load.py'), hit('python.lang.security.audit.eval-detected.eval-detected', 'src/load.py'));
    expect(r.findings.map((f) => [f.ruleId, f.severity, f.metadata?.originalSeverity ?? null])).toEqual([
      [COMPAT, 'info', 'high'],
      ['python.lang.security.audit.eval-detected.eval-detected', 'high', null],
    ]);
  });
});
