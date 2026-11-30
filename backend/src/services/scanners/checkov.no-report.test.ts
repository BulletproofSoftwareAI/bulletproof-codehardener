/**
 * checkov is never "clean" when it produced no report.
 *
 * Observed on six real full scans (2026-11-14): "checkov reported success with
 * zero findings and a degenerate output frame ("")". Reproduced in the scanner
 * image with the command the adapter runs: the configuration file this
 * product ships (scanner-configs/.checkov.yaml, mounted at /configs) named
 * three options checkov 3.4.0 does not have, so checkov printed its usage to
 * stderr, exited 2 and wrote nothing to stdout. The adapter tolerated every
 * non-zero exit and read the empty stdout as a successful run with no
 * findings. With the configuration file mounted, checkov had never read a file.
 *
 * The frames below are the shapes checkov 3.4.0 printed in the image
 * (measured, `--network none`); the checks listed are shortened.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ScanJobData } from '../queue/scan.queue.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('./extended-image.js', async (orig) => ({
  ...(await orig<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

type Reply = { stdout?: string; stderr?: string; err?: Record<string, unknown> };
/** What checkov answers: called with its argument vector. */
let checkov: (args: string[]) => Reply = () => ({});
const checkovCalls: string[][] = [];
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: string[], _opts: unknown, cb: Function) => {
    if (file === 'find') { cb(null, '/scan-target/Dockerfile\n', ''); return {}; }
    if (file !== 'checkov') { cb(null, '', ''); return {}; }
    checkovCalls.push(args);
    const r = checkov(args);
    cb(r.err ? Object.assign(new Error('Command failed'), r.err) : null, r.stdout ?? '', r.stderr ?? '');
    return {};
  }),
}));
let shippedConfigMounted = true;
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => (p === '/configs/.checkov.yaml' ? shippedConfigMounted
      : typeof p === 'string' && p.startsWith('/scan-target') ? false : actual.existsSync(p)),
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;
const run = async () => (await import('./checkov.js')).runCheckov(job);
const verdict = (r: Awaited<ReturnType<typeof run>>) => classifyScannerEntry({ scanner: r.scanner, success: r.success, skipped: r.skipped ?? false, skipReason: r.skipReason }).classification;

const USAGE = [
  'usage: checkov [-h] [-v] [--support] [-d DIRECTORY] [--add-check]',
  '               [--custom-tool-name CUSTOM_TOOL_NAME]',
  'checkov: error: unrecognized arguments: --no-guide=True --check-severity=CRITICAL --parallelism=4',
  '',
].join('\n');
const check = (id: string, file: string) => ({ check_id: id, check_name: `name of ${id}`, check_result: { result: 'x' }, file_path: file, file_line_range: [1, 2], resource: `${file}.` });
const summary = (passed: number, failed: number, extra: object = {}) => ({ passed, failed, skipped: 0, parsing_errors: 0, resource_count: 1, checkov_version: '3.4.0', ...extra });
/** Without `--quiet`: a clean Dockerfile and two clean workflows. */
const CLEAN = JSON.stringify([
  { check_type: 'dockerfile', results: { passed_checks: [check('CKV_DOCKER_2', '/Dockerfile'), check('CKV_DOCKER_5', '/Dockerfile')], failed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: summary(2, 0) },
  { check_type: 'github_actions', results: { passed_checks: [check('CKV_GHA_1', '/.github/workflows/ci.yml'), check('CKV_GHA_1', '/.github/workflows/codeql.yml')], failed_checks: [], skipped_checks: [], parsing_errors: [] }, summary: summary(2, 0) },
]);
/** The same project with `--quiet`: counts, and no list of what passed. */
const CLEAN_QUIET = JSON.stringify([
  { check_type: 'dockerfile', results: { failed_checks: [] }, summary: summary(2, 0) },
  { check_type: 'github_actions', results: { failed_checks: [] }, summary: summary(2, 0) },
]);
const FAILED = JSON.stringify({
  check_type: 'dockerfile',
  results: { passed_checks: [check('CKV_DOCKER_5', '/Dockerfile')], failed_checks: [check('CKV_DOCKER_3', '/Dockerfile')], skipped_checks: [], parsing_errors: [] },
  summary: summary(1, 1),
});
/** No framework matched a file (a project whose only YAML is mkdocs.yml). */
const NOTHING_MATCHED = JSON.stringify({ passed: 0, failed: 0, skipped: 0, parsing_errors: 0, resource_count: 0, checkov_version: '3.4.0' });

beforeEach(() => { checkovCalls.length = 0; shippedConfigMounted = true; checkov = () => ({}); });

describe('checkov: no report is a failure, never a clean scan', () => {
  it('exit 2 with nothing on stdout (the measured run): failed, with the exit code and what checkov said', async () => {
    checkov = () => ({ stdout: '', stderr: USAGE, err: { code: 2 } });
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/produced no report \(exit code 2\)/);
    expect(r.error).toMatch(/NOT checked/);
    expect(r.error).toContain('/configs/.checkov.yaml');
    expect(r.error).toContain('unrecognized arguments: --no-guide=True');
    expect(r.evidence).toBeUndefined();
    // What it was before: success with rawOutput "", which only the non-vacuity gate caught.
    expect(r.rawOutput).toBeUndefined();
  });

  it.each([
    ['exit 0 with an empty stdout', { stdout: '' }],
    ['exit 1 with a traceback and no JSON', { stdout: '', stderr: 'Traceback (most recent call last):\n  File "x.py"\nValueError: boom\n', err: { code: 1 } }],
    ['stdout that is not JSON', { stdout: 'Segmentation fault' }],
    ['a JSON value that is not a report', { stdout: '"ok"' }],
  ])('%s: failed', async (_name, reply) => {
    checkov = () => reply;
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/produced no report/);
  });

  it('a kill or a refused start is not an exit code: it is not read as a report either', async () => {
    checkov = () => ({ stdout: CLEAN, err: { killed: true, signal: 'SIGKILL' } });
    const r = await run();
    expect(r.success).toBe(false);
  });
});

describe('checkov: a clean run carries the evidence of what it read', () => {
  it('lists the files and counts the checks; checkov is run without --quiet so that it lists them', async () => {
    checkov = () => ({ stdout: CLEAN });
    const r = applyNonVacuityGate(await run());
    expect(checkovCalls).toHaveLength(1);
    expect(checkovCalls[0]).not.toContain('--quiet');
    expect(checkovCalls[0].slice(0, 4)).toEqual(['-d', '/scan-target', '--output', 'json']);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.evidence?.filesAnalyzed).toBe(3);
    expect(r.evidence?.rulesEvaluated).toBe(4);
    expect(r.evidence?.scanScope).toMatch(/3 files, 4 checks \(4 passed, 0 failed\), frameworks: dockerfile, github_actions/);
    expect(verdict(r)).toBe('covered');
  });

  it('failed checks are findings, with exit 1 (no soft-fail) and with exit 0 (soft-fail)', async () => {
    for (const err of [{ code: 1 }, undefined]) {
      checkov = () => ({ stdout: FAILED, ...(err ? { err } : {}) });
      const r = await run();
      expect(r.success).toBe(true);
      expect(r.findings.map((f) => [f.ruleId, f.filePath, f.lineNumber])).toEqual([['CKV_DOCKER_3', '/Dockerfile', 1]]);
      expect(r.evidence?.rulesEvaluated).toBe(2);
      expect(r.evidence?.filesAnalyzed).toBe(1);
    }
  });

  it('a report larger than the output bound: run again with --quiet; the counts stand and no file count is invented', async () => {
    checkov = (args) => (args.includes('--quiet') ? { stdout: CLEAN_QUIET } : { err: { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER', killed: true } });
    const r = await run();
    expect(checkovCalls.map((a) => a.includes('--quiet'))).toEqual([false, true]);
    expect(r.success).toBe(true);
    expect(r.evidence?.rulesEvaluated).toBe(4);
    expect(r.evidence && 'filesAnalyzed' in r.evidence).toBe(false);
    expect(r.evidence?.scanScope).toMatch(/files not listed/);
  });

  it('files checkov could not parse still make the result incomplete', async () => {
    checkov = () => ({ stdout: JSON.stringify({ check_type: 'terraform', results: { failed_checks: [] }, summary: summary(0, 0, { parsing_errors: 2, resource_count: 0 }) }) });
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/2 file\(s\) with parsing errors/);
  });
});

describe('checkov: it ran and there was nothing for it', () => {
  it.each([
    ['its bare summary (no framework matched a file)', NOTHING_MATCHED],
    ['a framework frame with no check evaluated', JSON.stringify({ check_type: 'kubernetes', results: { passed_checks: [], failed_checks: [] }, summary: summary(0, 0, { resource_count: 0 }) })],
  ])('%s: a reasoned skip, not a clean scan and not a failure', async (_name, stdout) => {
    checkov = () => ({ stdout });
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toMatch(/evaluated no check/);
    expect(r.evidence).toBeUndefined();
    expect(verdict(r)).toBe('not_applicable');
  });
});

describe('the configuration file this product ships for checkov', () => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const config = readFileSync(path.resolve(HERE, '../../../../scanner-configs/.checkov.yaml'), 'utf8');
  /** Every long option of checkov 3.4.0 (`checkov --help` in the scanner-extended image, 2026-11-14). */
  const CHECKOV_3_4_OPTIONS = new Set(('add-check baseline bc-api-key block-list-secret-scan branch ca-certificate check compact config-file create-baseline '
    + 'create-config custom-tool-name deep-analysis directory docker-image dockerfile-path download-external-modules enable-secret-scan-all-files '
    + 'evaluate-variables external-checks-dir external-checks-git external-checks-public-key external-modules-download-path file framework '
    + 'hard-fail-on include-all-checkov-policies list mask no-cert-verify no-fail-on-crash output output-baseline-as-skipped output-bc-ids '
    + 'output-file-path policy-metadata-filter policy-metadata-filter-exception prisma-api-url quiet repo-id repo-root-for-plan-enrichment '
    + 'run-all-external-checks scan-secrets-history secrets-history-timeout secrets-scan-file-type show-config skip-check skip-cve-package '
    + 'skip-download skip-framework skip-path skip-resources-without-violations skip-results-upload soft-fail soft-fail-on summary-position '
    + 'support use-enforcement-rules var-file').split(' '));
  const keys = [...config.matchAll(/^([A-Za-z][A-Za-z0-9-]*):/gm)].map((m) => m[1]);
  const listOf = (key: string) => (config.match(new RegExp(`^${key}:\\n((?:[ \\t]+(?:-|#).*\\n|\\n)+)`, 'm'))?.[1] ?? '')
    .split('\n').map((l) => l.trim()).filter((l) => l.startsWith('- ')).map((l) => l.slice(2).split(/\s+#/)[0].trim().replace(/^'(.*)'$/, '$1'));

  it('names only options checkov has (one it does not have fails every run with exit 2)', () => {
    expect(keys.length).toBeGreaterThan(5);
    expect(keys).toContain('skip-path');
    expect(keys.filter((k) => !CHECKOV_3_4_OPTIONS.has(k))).toEqual([]);
    for (const gone of ['no-guide', 'check-severity', 'parallelism']) expect(keys).not.toContain(gone);
  });

  it('suppresses no check: no skip list, no allow-list, no baseline, no severity or policy filter', () => {
    // Each of these options removes findings from every project's report without anyone having decided it for that project.
    const SUPPRESSING = ['skip-check', 'skip-framework', 'check', 'baseline', 'skip-cve-package', 'soft-fail-on',
      'skip-resources-without-violations', 'policy-metadata-filter', 'policy-metadata-filter-exception', 'use-enforcement-rules'];
    expect(keys.filter((k) => SUPPRESSING.includes(k))).toEqual([]);
    // Not as a key in any spelling (checkov also reads `skip_check`), and no check ID left over from a list.
    const live = config.split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
    expect(live).not.toMatch(/skip[-_](check|framework)|baseline/i);
    expect(live).not.toMatch(/\bCKV2?_[A-Z0-9]+_\d+\b/);
  });

  it('skips directories by name, never every path that contains the name', () => {
    const skip = listOf('skip-path');
    expect(skip.length).toBeGreaterThan(5);
    for (const entry of skip) expect(entry, entry).toMatch(/^\/[^/]+\/$/);
    const skipped = (p: string) => skip.some((e) => new RegExp(e).test(p));
    // Measured with the bare names: `.git` dropped `.github/`, and `test` dropped `contest/`.
    for (const kept of ['/scan-target/.github/workflows/ci.yml', '/scan-target/contest/Dockerfile', '/scan-target/latest/main.tf', '/scan-target/inspector/Dockerfile', '/scan-target/Dockerfile']) {
      expect(skipped(kept), kept).toBe(false);
    }
    for (const dropped of ['/scan-target/.git/config', '/scan-target/node_modules/x/Dockerfile', '/scan-target/svc/tests/Dockerfile', '/scan-target/.terraform/modules/m/main.tf']) {
      expect(skipped(dropped), dropped).toBe(true);
    }
  });

  it('does not download Terraform modules from sources the scanned repository names', () => {
    expect(config).toMatch(/^download-external-modules: false$/m);
  });
});
