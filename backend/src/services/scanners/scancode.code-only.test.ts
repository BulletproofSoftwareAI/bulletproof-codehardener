/**
 * scancode LICENSE-SNIPPET-001 reads source code only and reads a license expression as an expression.
 *
 * Operator ruling 2026-11-29 on the 0.2.2 closure triage (CLOSURE.md, product defect 5, 68 findings):
 * "Code only + parse OR". The rule fired on any text that names GPL/AGPL: SBOM tables, sentences saying
 * "no GPL dependencies", licence-policy lists, SPDX examples in a vendored schema and saved reports; and a
 * multi-licence `OR` was read as GPL. The report below is shaped like scancode 32.x output (as in
 * scancode.default-exclusions.test.ts); the paths are the triage's.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const state = vi.hoisted(() => ({ report: '' as string }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'scancode') {
      const out = args[args.indexOf('--json-pp') + 1];
      mkdirSync(path.dirname(out), { recursive: true });
      writeFileSync(out, state.report);
    }
    cb(null, file === 'which' ? '/usr/local/bin/scancode\n' : '', '');
  },
}));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ paths: ['/scan-target/a.c'], status: 'ok' }) }));

import { runScancode, licenseExpressionRisk, isSourceCodeFile } from './scancode.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: ['scancode'] } as ScanJobData;
const file = (p: string, detection: string, matches: string[] = [detection]) => ({
  path: `scan-target/${p}`, type: 'file', scan_errors: [],
  license_detections: [{ license_expression: detection, matches: matches.map((k) => ({ license_expression: k, score: 100, start_line: 3, end_line: 20, matched_text: 'GNU General Public License' })) }],
});
const report = (...files: unknown[]) => JSON.stringify({ headers: [{ errors: [], extra_data: { files_count: files.length } }], files });
const open = (r: Awaited<ReturnType<typeof runScancode>>) => r.findings.filter((f) => !defaultExclusionOf(f)).map((f) => [f.filePath, f.metadata?.licenseKey, f.severity]);

describe('licenseExpressionRisk (parse OR)', () => {
  it.each([
    ['mit OR gpl-2.0', null],
    ['MPL-1.1 OR GPL-2.0-only OR LGPL-2.1-or-later', 'medium'],
    ['Apache-2.0 AND (MIT OR GPL-2.0-only)', null],
    ['gpl-2.0 AND mit', 'critical'],
    ['(mit OR bsd-new) AND agpl-3.0-plus', 'critical'],
    ['gpl-2.0 WITH classpath-exception-2.0', 'critical'],
    ['gpl-2.0 WITH classpath-exception-2.0 OR mit', null],
    ['lgpl-2.1-plus OR gpl-2.0-plus', 'high'],
    ['mit', null],
    ['gpl-3.0', 'critical'],
  ])('%s -> %s', (expression, severity) => {
    expect(licenseExpressionRisk(expression)?.severity ?? null).toBe(severity);
  });

  it.each(['gpl-2.0 OR', '(mit OR gpl-2.0', 'AND mit', ''])('%j does not parse (undefined: the caller looks it up whole)', (expression) => {
    expect(licenseExpressionRisk(expression)).toBeUndefined();
  });
});

describe('isSourceCodeFile (code only)', () => {
  it.each(['src/gpl.c', 'lib/x.py', 'backend/src/a.ts', 'web/App.tsx', 'tools/run.sh', 'include/q.HPP'])('%s is code', (p) => {
    expect(isSourceCodeFile(p)).toBe(true);
  });
  it.each(['docs/SBOM.md', 'NOTICE.txt', 'docs/sbom/image.cdx.json', 'sbom.spdx', 'scanner-configs/trivy.yaml',
    'schemas/cyclonedx/1.7/bom-1.7.schema.json', 'backend/Dockerfile.scanner', 'Makefile', 'LICENSE', '.c'])('%s is not', (p) => {
    expect(isSourceCodeFile(p)).toBe(false);
  });
});

describe('scancode LICENSE-SNIPPET-001 on the triage\'s files', () => {
  beforeEach(() => { state.report = ''; });

  it('documents, SBOMs, policy lists, a vendored schema and saved reports are set aside, marked and counted', async () => {
    state.report = report(
      file('docs/SBOM.md', 'gpl-3.0'),
      file('agents/conductor-doc-gen.md', 'agpl-3.0'),
      file('docs/sbom/2026-11-05-markdown-for-agents-image.cdx.json', 'gpl-2.0'),
      file('schemas/cyclonedx/1.7/bom-1.7.schema.json', 'gpl-2.0'),
      file('scanner-configs/trivy.yaml', 'agpl-3.0'),
      file('evidence/phase4-hardening/governance-plugin-scan.json', 'gpl-2.0'),
      file('backend/Dockerfile.scanner', 'gpl-3.0'),
    );
    const r = await runScancode(job);
    expect(open(r)).toEqual([]);
    expect(r.findings).toHaveLength(7);
    expect(r.findings.every((f) => defaultExclusionOf(f)?.rule === 'scancode.not-source-code')).toBe(true);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'scancode.not-source-code')).toMatchObject({ count: 7, unit: 'matches' });
  });

  it('GPL text copied into .c, .py and .ts files is still reported (negative control)', async () => {
    state.report = report(file('src/gpl.c', 'gpl-2.0-plus'), file('lib/vendored.py', 'gpl-3.0'), file('src/util.ts', 'agpl-3.0'));
    const r = await runScancode(job);
    expect(open(r)).toEqual([
      ['src/gpl.c', 'gpl-2.0-plus', 'critical'],
      ['lib/vendored.py', 'gpl-3.0', 'critical'],
      ['src/util.ts', 'agpl-3.0', 'critical'],
    ]);
  });

  it('an OR with a permissive side is compliant; an AND with GPL is not', async () => {
    state.report = report(
      file('src/dual.c', 'mit OR gpl-2.0'),
      file('src/split.c', 'mit OR gpl-2.0', ['mit', 'gpl-2.0']),
      file('src/both.c', 'gpl-2.0 AND mit'),
      file('src/tri.c', 'mpl-1.1 OR gpl-2.0 OR lgpl-2.1-plus'),
    );
    const r = await runScancode(job);
    expect(open(r)).toEqual([
      ['src/both.c', 'gpl-2.0 AND mit', 'critical'],
      ['src/tri.c', 'mpl-1.1 OR gpl-2.0 OR lgpl-2.1-plus', 'medium'],
    ]);
  });
});
