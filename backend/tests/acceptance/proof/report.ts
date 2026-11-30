/**
 * Rendering and durable recording for the BRD §6 proof harness.
 *
 * NFR-SB-D002 requires ">=2 independent runs; both recorded", and Appendix Z.2
 * clause 5 requires that "CI must record the negative-control result, not merely
 * the positive one". Both are recording requirements, not merely assertion
 * requirements — so every suite execution, positive or negative, passing or
 * failing, is written to disk here under a run id that never collides.
 *
 * Artifacts land under `reports/brd6-proof/`. Nothing is ever overwritten: a run
 * whose artifact already exists is a bug in the caller's run id, and is treated
 * as one.
 */

import { mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { AssertionSuiteResult } from './types.js';

/** Repo-root-relative directory for proof artifacts. */
export const ARTIFACT_DIR = 'reports/brd6-proof';

const STATUS_GLYPH: Record<string, string> = {
  PASS: 'PASS',
  FAIL: 'FAIL',
  NOT_EVALUABLE: 'NOT_EVALUABLE',
};

/** Render one suite as plain text. Deterministic — no timestamps, no colour. */
export function renderSuite(suite: AssertionSuiteResult): string {
  const lines: string[] = [];
  lines.push('='.repeat(78));
  lines.push(`SUITE   : ${suite.suite}`);
  lines.push(`SOURCE  : ${suite.sourceLabel}`);
  lines.push(`VERDICT : ${suite.verdict}`);
  lines.push('='.repeat(78));
  for (const r of suite.results) {
    lines.push('');
    lines.push(`[${STATUS_GLYPH[r.status]}] ${r.id} — ${r.name}`);
    lines.push(`  spec (${r.provenance}):`);
    for (const l of wrap(r.spec, 72)) lines.push(`    ${l}`);
    lines.push('  result:');
    for (const l of wrap(r.message, 72)) lines.push(`    ${l}`);
  }
  lines.push('');
  const counts = suite.results.reduce<Record<string, number>>((a, r) => {
    a[r.status] = (a[r.status] ?? 0) + 1;
    return a;
  }, {});
  lines.push(
    `SUMMARY : ${counts['PASS'] ?? 0} PASS, ${counts['FAIL'] ?? 0} FAIL, ` +
      `${counts['NOT_EVALUABLE'] ?? 0} NOT_EVALUABLE  ->  ${suite.verdict}`
  );
  return lines.join('\n');
}

function wrap(text: string, width: number): string[] {
  const out: string[] = [];
  for (const para of text.split('\n')) {
    let line = '';
    for (const word of para.split(/\s+/)) {
      if (line.length === 0) line = word;
      else if (line.length + 1 + word.length <= width) line += ' ' + word;
      else {
        out.push(line);
        line = word;
      }
    }
    out.push(line);
  }
  return out;
}

export interface RunArtifact {
  /** Unique per execution; used as the filename stem. */
  runId: string;
  /** `must-find-dry-run`, `live-proof-scan`, `negative-control`, … */
  kind: string;
  createdAt: string;
  /** Free-form context: fixture guard output, scan ids, timings, model, … */
  context: Record<string, unknown>;
  suites: AssertionSuiteResult[];
  /** PASS only when every suite is PASS. */
  overallVerdict: 'PASS' | 'FAIL' | 'INCOMPLETE';
}

export function overall(suites: AssertionSuiteResult[]): RunArtifact['overallVerdict'] {
  if (suites.some((s) => s.verdict === 'FAIL')) return 'FAIL';
  if (suites.some((s) => s.verdict === 'INCOMPLETE')) return 'INCOMPLETE';
  return 'PASS';
}

/**
 * Write a run artifact as JSON plus a human-readable transcript.
 * Returns the absolute paths written.
 *
 * `repoRoot` must be the repository root; artifacts are written beneath it so a
 * run driven from `backend/` and one driven from the root land in the same place.
 */
export function writeRunArtifact(repoRoot: string, artifact: RunArtifact): { json: string; txt: string } {
  const dir = join(repoRoot, ARTIFACT_DIR);
  mkdirSync(dir, { recursive: true });

  const jsonPath = join(dir, `${artifact.runId}.json`);
  const txtPath = join(dir, `${artifact.runId}.txt`);

  for (const p of [jsonPath, txtPath]) {
    if (existsSync(p)) {
      throw new Error(
        `Refusing to overwrite an existing proof artifact: ${p}. NFR-SB-D002 requires each ` +
          `independent run to be recorded separately; a colliding run id would destroy one of them.`
      );
    }
    mkdirSync(dirname(p), { recursive: true });
  }

  writeFileSync(jsonPath, JSON.stringify(artifact, null, 2) + '\n', 'utf8');

  const header = [
    '='.repeat(78),
    `BRD §6 PROOF HARNESS — ${artifact.kind}`,
    `run id     : ${artifact.runId}`,
    `created    : ${artifact.createdAt}`,
    `verdict    : ${artifact.overallVerdict}`,
    '='.repeat(78),
    '',
    'CONTEXT',
    JSON.stringify(artifact.context, null, 2),
    '',
  ].join('\n');

  writeFileSync(txtPath, header + artifact.suites.map(renderSuite).join('\n\n') + '\n', 'utf8');
  return { json: jsonPath, txt: txtPath };
}

/** `20260817T143012Z-must-find-dry-run` — sortable, collision-resistant. */
export function makeRunId(kind: string, when: Date = new Date()): string {
  const stamp = when.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return `${stamp}-${kind}`;
}
