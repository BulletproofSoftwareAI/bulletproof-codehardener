#!/usr/bin/env tsx
/**
 * Run the BRD §6.2 MUST-FIND assertion set against a RECORDED findings artifact.
 *
 * This is the harness proving itself without spending a token of Anthropic
 * quota. `reports/llm-scan-ab/fixed.json` and `shipped.json` are exactly what
 * BRD §6.1 says they are — the recorded target behaviour and the recorded
 * pre-fix baseline — so running the assertion set against them answers the only
 * question that matters about an assertion set: does it discriminate?
 *
 *   fixed.json   -> MUST PASS   (a suite that fails the known-good is broken)
 *   shipped.json -> MUST FAIL   (a suite that passes the known-bad is vacuous)
 *
 * Usage:
 *   npx tsx tests/acceptance/cli/assert-findings.ts <artifact.json> [--record] [--expect PASS|FAIL]
 *
 * Exit codes:
 *   0  verdict matched --expect (or, with no --expect, verdict is PASS)
 *   1  verdict did not match
 *   2  the artifact could not be read or parsed
 */

import { readFileSync } from 'node:fs';
import { resolve, basename } from 'node:path';
import { adaptRecordedAb } from '../proof/adapters.js';
import {
  assertNegativeControl,
  diagnoseRelaxedSubject,
  matcherSensitivity,
  runMustFindSuite,
} from '../proof/must-find.js';
import { makeRunId, overall, renderSuite, writeRunArtifact } from '../proof/report.js';
import { summarize, type AssertionSuiteResult } from '../proof/types.js';

/** The repo root, relative to this file (backend/tests/acceptance/cli/). */
const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..');

function usage(): never {
  process.stderr.write(
    'usage: assert-findings.ts <artifact.json> [--record] [--expect PASS|FAIL|INCOMPLETE]\n'
  );
  process.exit(2);
}

function main(): void {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') usage();

  const artifactPath = resolve(argv[0]!);
  const record = argv.includes('--record');
  const expectIdx = argv.indexOf('--expect');
  const expected = expectIdx >= 0 ? argv[expectIdx + 1] : undefined;
  if (expectIdx >= 0 && !['PASS', 'FAIL', 'INCOMPLETE'].includes(expected ?? '')) usage();

  let doc: unknown;
  try {
    doc = JSON.parse(readFileSync(artifactPath, 'utf8'));
  } catch (err) {
    process.stderr.write(`FATAL: cannot read/parse ${artifactPath}: ${String(err)}\n`);
    process.exit(2);
  }

  let set;
  try {
    set = adaptRecordedAb(doc, basename(artifactPath));
  } catch (err) {
    process.stderr.write(`FATAL: ${String(err instanceof Error ? err.message : err)}\n`);
    process.exit(2);
  }

  const suites: AssertionSuiteResult[] = [runMustFindSuite(set)];

  // The NEGATIVE CONTROL is a property of the SHIPPED arm only. Running it
  // against a fixed-arm artifact is a category error, so it is applied by arm
  // rather than unconditionally — and its absence is stated, not silent.
  if (set.arm === 'shipped') {
    suites.push(summarize('BRD §6.2 NEGATIVE CONTROL', set.sourceLabel, [assertNegativeControl(set)]));
  }

  for (const s of suites) process.stdout.write(renderSuite(s) + '\n\n');

  // DIAGNOSTICS. Printed after the graded suites, never summed into them.
  const diagnostics = diagnoseRelaxedSubject(set);
  const sensitivity = matcherSensitivity(set);
  if (diagnostics.length > 0) {
    process.stdout.write(
      renderSuite({
        suite: 'DIAGNOSTICS (NOT GRADED — no effect on verdict or exit code)',
        sourceLabel: set.sourceLabel,
        results: diagnostics,
        verdict: 'INCOMPLETE',
      })
        // The suite renderer prints a VERDICT line; diagnostics have none.
        .replace(/^VERDICT : .*$/m, 'VERDICT : (none — diagnostic output)')
        .replace(/^SUMMARY : .*$/m, 'SUMMARY : diagnostic only') + '\n\n'
    );
  }
  if (sensitivity !== null) {
    process.stdout.write(
      'MATCHER SENSITIVITY (assertion 2, diagnostic)\n' + JSON.stringify(sensitivity, null, 2) + '\n\n'
    );
  }

  const verdict = overall(suites);
  process.stdout.write(
    `ARTIFACT : ${artifactPath}\n` +
      `ARM      : ${set.arm}\n` +
      `FINDINGS : ${set.findings.length}\n` +
      `OVERALL  : ${verdict}\n` +
      (set.arm !== 'shipped'
        ? 'NOTE     : the §6.2 NEGATIVE CONTROL was NOT run — it is a property of the shipped arm.\n'
        : '')
  );

  if (record) {
    const runId = makeRunId(`assert-${basename(artifactPath).replace(/\.json$/, '')}`);
    const { json, txt } = writeRunArtifact(REPO_ROOT, {
      runId,
      kind: `dry-run assertion of recorded artifact (${set.arm} arm)`,
      createdAt: new Date().toISOString(),
      context: {
        artifactPath,
        arm: set.arm,
        findingCount: set.findings.length,
        quotaSpent: 'none — recorded artifact, no live scan',
        diagnostics,
        matcherSensitivity: sensitivity,
      },
      suites,
      overallVerdict: verdict,
    });
    process.stdout.write(`RECORDED : ${json}\n           ${txt}\n`);
  }

  if (expected !== undefined) {
    if (verdict !== expected) {
      process.stderr.write(`\nEXPECTATION UNMET: expected ${expected}, got ${verdict}\n`);
      process.exit(1);
    }
    process.stdout.write(`EXPECTED : ${expected} — matched.\n`);
    process.exit(0);
  }

  process.exit(verdict === 'PASS' ? 0 : 1);
}

main();
