#!/usr/bin/env tsx
/**
 * BRD §6 LIVE PROOF SCAN runner.
 *
 * Drives a real `deep` scan of the pinned fixture through the product's own REST
 * API, polls it to completion, reads back findings AND the persisted per-scanner
 * coverage, then runs the §6.2 MUST-FIND set and the §6.3 live gates over the
 * result and records everything.
 *
 * THIS SPENDS ANTHROPIC QUOTA. It is the operator's call to run it, and every
 * precondition that could invalidate the run is asserted BEFORE the first token
 * is spent — fixture pin, build freshness, consent gate, LLM enablement, bridge
 * reachability. A run that was going to be meaningless fails in the preflight,
 * for free.
 *
 * Usage, from backend/:
 *   npx tsx tests/acceptance/cli/run-proof-scan.ts --runs 2
 *
 * Options:
 *   --runs N          independent runs to perform (default 2, per NFR-SB-D002)
 *   --base URL        API base (default http://localhost:7002)
 *   --user EMAIL      X-User-Id (default dev@codehardener.local)
 *   --profile NAME    scan profile (default deep)
 *   --timeout MIN     per-run poll ceiling in minutes (default 45)
 *   --preflight-only  run every precondition check and STOP. Spends nothing.
 *
 * Exit codes: 0 all runs PASS · 1 a run did not PASS · 2 preflight failed
 */

import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';

import { adaptLiveFindings } from '../proof/adapters.js';
import { assertFixturePinned, FIXTURE_PINNED_SHA, FIXTURE_REPO_URL } from '../proof/fixture-guard.js';
import { runLiveGates } from '../proof/live-gates.js';
// NOTE: the §6.2 NEGATIVE CONTROL is deliberately NOT run here. It is a property
// of the SHIPPED arm ("running the same target through the shipped exclusion
// block"), and this runner drives the FIXED arm. Its recorded evaluation lives in
// `cli/negative-control.ts`, against `reports/llm-scan-ab/shipped.json`.
import { runMustFindSuite } from '../proof/must-find.js';
import { makeRunId, overall, renderSuite, writeRunArtifact } from '../proof/report.js';
import { buildTimingReport, observeTiming, type TimingObservation } from '../proof/timing.js';
import type { AssertionSuiteResult, ProofScanRecord, ProofScannerRow } from '../proof/types.js';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..');
const PG_CONTAINER = 'codehardener-postgres-1';
const PG_USER = 'codehardener';
const PG_DB = 'codehardener';

interface Opts {
  runs: number;
  base: string;
  user: string;
  profile: string;
  timeoutMs: number;
  preflightOnly: boolean;
}

function parseArgs(): Opts {
  const a = process.argv.slice(2);
  const get = (flag: string, dflt: string): string => {
    const i = a.indexOf(flag);
    return i >= 0 && a[i + 1] !== undefined ? a[i + 1]! : dflt;
  };
  return {
    runs: Number(get('--runs', '2')),
    base: get('--base', 'http://localhost:7002').replace(/\/$/, ''),
    user: get('--user', 'dev@codehardener.local'),
    profile: get('--profile', 'deep'),
    timeoutMs: Number(get('--timeout', '45')) * 60_000,
    preflightOnly: a.includes('--preflight-only'),
  };
}

function log(msg: string): void {
  process.stdout.write(`${new Date().toISOString()}  ${msg}\n`);
}

// ────────────────────────────────────────────────────────────────────────────
// HTTP
// ────────────────────────────────────────────────────────────────────────────

/**
 * The API envelope. Success is `{success:true, data}`; failure is
 * `{success:false, error:{code,message,details}}` — the code is NESTED under
 * `error`, not top-level, and reading it from the wrong place is how a failed
 * precondition check reports a blank reason.
 */
interface ApiResult<T> {
  httpStatus: number;
  body: {
    success?: boolean;
    data?: T;
    error?: { code?: string; message?: string; details?: unknown };
  } | null;
  rawText: string;
}

/** The error code, wherever the envelope put it. `''` when there is none. */
function errorCode<T>(r: ApiResult<T>): string {
  return r.body?.error?.code ?? '';
}

async function api<T>(
  opts: Opts,
  method: string,
  path: string,
  body?: unknown
): Promise<ApiResult<T>> {
  const res = await fetch(`${opts.base}${path}`, {
    method,
    headers: {
      'X-User-Id': opts.user,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const rawText = await res.text();
  let parsed: ApiResult<T>['body'] = null;
  try {
    parsed = JSON.parse(rawText) as ApiResult<T>['body'];
  } catch {
    /* non-JSON body — kept in rawText */
  }
  return { httpStatus: res.status, body: parsed, rawText };
}

// ────────────────────────────────────────────────────────────────────────────
// Database (the read log is deliberately NOT served over REST)
// ────────────────────────────────────────────────────────────────────────────

/**
 * Run one read-only SQL statement inside the postgres container.
 *
 * argv only — the statement is passed as a single `-c` argument and never
 * concatenated into a shell string. Callers pass IDs that came from this same
 * API, but the rule holds regardless of provenance.
 */
function psql(sqlText: string): string {
  return execFileSync(
    'docker',
    ['exec', '-i', PG_CONTAINER, 'psql', '-U', PG_USER, '-d', PG_DB, '-tAc', sqlText],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000 }
  ).trim();
}

/**
 * Read the persisted scan row. `scanners_executed` carries `evidence.filesReadLog`,
 * which `GET /api/v1/scans/:id` strips (the controller whitelists 13 evidence
 * keys and the read log is not among them), so AC-002.RL is only assertable from
 * here.
 */
function readScanFromDb(scanId: string): ProofScanRecord {
  const row = psql(
    `SELECT json_build_object(
       'scanId', id::text,
       'projectId', project_id::text,
       'status', status,
       'score', score,
       'duration', duration,
       'scannersExecuted', COALESCE(scanners_executed, '[]'::jsonb),
       'startedAt', started_at,
       'completedAt', completed_at
     )::text FROM scans WHERE id = '${assertUuid(scanId)}'`
  );
  if (!row) throw new Error(`scan ${scanId} not found in the database`);
  // The JSONB blob is untrusted-shaped by construction, so it is parsed as
  // `unknown` and narrowed explicitly rather than asserted into the target type.
  const parsed = JSON.parse(row) as Omit<ProofScanRecord, 'scannersExecuted'> & {
    scannersExecuted: unknown;
  };

  const rows: ProofScannerRow[] = Array.isArray(parsed.scannersExecuted)
    ? (parsed.scannersExecuted as Record<string, unknown>[])
        .filter((r) => !String(r['scanner'] ?? '').startsWith('_'))
        .map((r) => ({
          scanner: String(r['scanner'] ?? ''),
          success: Boolean(r['success']),
          skipped: r['skipped'] === true,
          skipReason: (r['skipReason'] as string | undefined) ?? null,
          duration: typeof r['duration'] === 'number' ? r['duration'] : undefined,
          evidence: (r['evidence'] as ProofScannerRow['evidence']) ?? null,
        }))
    : [];

  return { ...parsed, scannersExecuted: rows };
}

/** Reject anything that is not a plain UUID before it reaches a SQL string. */
function assertUuid(id: string): string {
  if (!/^[0-9a-fA-F-]{36}$/.test(id)) throw new Error(`refusing to interpolate a non-UUID id: ${id}`);
  return id;
}

function readLlmEnabled(projectId: string): { consent: string; enabled: boolean } {
  const out = psql(
    `SELECT llm_analysis_consent || '|' || llm_analysis_enabled::text
       FROM projects WHERE id = '${assertUuid(projectId)}'`
  );
  const [consent, enabled] = out.split('|');
  return { consent: consent ?? '', enabled: enabled === 't' || enabled === 'true' };
}

// ────────────────────────────────────────────────────────────────────────────
// Preflight — everything that can invalidate a run, checked before quota
// ────────────────────────────────────────────────────────────────────────────

interface PreflightCheck {
  id: string;
  ok: boolean;
  message: string;
}

async function preflight(opts: Opts): Promise<{ ok: boolean; checks: PreflightCheck[]; context: Record<string, unknown> }> {
  const checks: PreflightCheck[] = [];
  const context: Record<string, unknown> = {};

  // P0 — NFR-SB-D004 fixture pin. First, because it is free and everything else
  // is meaningless without it.
  try {
    const guard = assertFixturePinned();
    context['fixtureGuard'] = guard;
    checks.push({ id: 'P0', ok: true, message: `P0 PASS: fixture pinned at ${FIXTURE_PINNED_SHA}, clean, all anchor files present.` });
  } catch (err) {
    checks.push({ id: 'P0', ok: false, message: String(err instanceof Error ? err.message : err) });
    return { ok: false, checks, context };
  }

  // P1 — the API is up.
  try {
    const health = await api<{ status?: string }>(opts, 'GET', '/health');
    const ok = health.httpStatus === 200;
    checks.push({
      id: 'P1',
      ok,
      message: ok
        ? `P1 PASS: ${opts.base}/health -> 200.`
        : `P1 FAIL: ${opts.base}/health -> ${health.httpStatus}. Is the stack up? \`docker compose up -d\``,
    });
    if (!ok) return { ok: false, checks, context };
  } catch (err) {
    checks.push({ id: 'P1', ok: false, message: `P1 FAIL: cannot reach ${opts.base}: ${String(err)}` });
    return { ok: false, checks, context };
  }

  // P2 — dev auth works.
  const me = await api<unknown>(opts, 'GET', '/api/v1/projects?limit=1');
  const authOk = me.httpStatus === 200;
  checks.push({
    id: 'P2',
    ok: authOk,
    message: authOk
      ? `P2 PASS: X-User-Id '${opts.user}' authenticates (GET /api/v1/projects -> 200).`
      : `P2 FAIL: GET /api/v1/projects -> ${me.httpStatus} ${me.rawText.slice(0, 200)}. Dev-mode ` +
        `X-User-Id auth requires CODEHARDENER_DEV_HEADER_AUTH=1 and NODE_ENV other than production on the backend.`,
  });
  if (!authOk) return { ok: false, checks, context };

  // P3 — BUILD FRESHNESS. The consent gate runs BEFORE zod validation, so an
  // EMPTY body distinguishes the builds decisively and creates nothing either way:
  //   consent-enforcing build -> 400 CONSENT_REQUIRED
  //   stale build             -> 422 VALIDATION_ERROR (name is required)
  // Without this check a run can complete with llm_analysis_enabled=false and
  // every LLM stage skipped, producing a confident, empty, meaningless result.
  const probe = await api<unknown>(opts, 'POST', '/api/v1/projects', {});
  const code = errorCode(probe);
  const consentEnforced = probe.httpStatus === 400 && code === 'CONSENT_REQUIRED';
  context['buildFreshnessProbe'] = { httpStatus: probe.httpStatus, code, body: probe.rawText.slice(0, 300) };
  checks.push({
    id: 'P3',
    ok: consentEnforced,
    message: consentEnforced
      ? 'P3 PASS: the running backend enforces the consent gate (empty body -> 400 CONSENT_REQUIRED), ' +
        'so it postdates the consent work and `consent: "granted"` will actually take effect.'
      : `P3 FAIL: the running backend did NOT reject an empty body with 400 CONSENT_REQUIRED ` +
        `(got HTTP ${probe.httpStatus}, code '${code || '(none)'}': ${probe.rawText.slice(0, 200)}). ` +
        `A 422 VALIDATION_ERROR here means zod ran FIRST, i.e. the consent gate that is supposed to ` +
        `precede it is not in the running binary. That is the signature of a STALE BACKEND IMAGE predating ` +
        `the consent controller. On such a build \`consent\` is ignored, llm_analysis_enabled stays ` +
        `false, every LLM stage skips, and the proof scan produces a clean-looking empty result that ` +
        `proves nothing. Rebuild first:  docker compose build backend && docker compose up -d backend`,
  });
  if (!consentEnforced) return { ok: false, checks, context };

  // P4 — postgres is reachable for the read-log read.
  try {
    const one = psql('SELECT 1');
    const ok = one === '1';
    checks.push({
      id: 'P4',
      ok,
      message: ok
        ? `P4 PASS: ${PG_CONTAINER} reachable; evidence.filesReadLog (AC-002.RL) is readable.`
        : `P4 FAIL: unexpected psql response: ${one}`,
    });
    if (!ok) return { ok: false, checks, context };
  } catch (err) {
    checks.push({
      id: 'P4',
      ok: false,
      message:
        `P4 FAIL: cannot query ${PG_CONTAINER}: ${String(err)}. AC-002.RL reads ` +
        `scans.scanners_executed directly because the read log is never served over REST.`,
    });
    return { ok: false, checks, context };
  }

  return { ok: checks.every((c) => c.ok), checks, context };
}

// ────────────────────────────────────────────────────────────────────────────
// One run
// ────────────────────────────────────────────────────────────────────────────

interface RunOutcome {
  runIndex: number;
  projectId: string;
  scanId: string;
  verdict: 'PASS' | 'FAIL' | 'INCOMPLETE';
  timing: TimingObservation;
  artifactPaths: { json: string; txt: string };
}

async function doRun(opts: Opts, runIndex: number, preflightContext: Record<string, unknown>): Promise<RunOutcome> {
  const stamp = new Date().toISOString().replace(/[-:.]/g, '').slice(0, 15);
  const projectName = `brd6-proof-${stamp}-r${runIndex}`;

  // 1. Create the project. `consent: 'granted'` at CREATION is the whole gate:
  //    `llm_analysis_enabled` is a GENERATED column off consent and the update
  //    schema has no consent key, so it cannot be turned on afterwards.
  log(`run ${runIndex}: creating project ${projectName}`);
  const created = await api<{ id: string }>(opts, 'POST', '/api/v1/projects', {
    name: projectName,
    description: `BRD §6 proof scan, fixture ${FIXTURE_PINNED_SHA}, run ${runIndex}`,
    repositoryUrl: FIXTURE_REPO_URL,
    defaultBranch: 'main',
    consent: 'granted',
  });
  if (created.httpStatus !== 201 || !created.body?.data?.id) {
    throw new Error(
      `run ${runIndex}: project creation failed: ${created.httpStatus} ${created.rawText.slice(0, 400)}`
    );
  }
  const projectId = created.body.data.id;
  log(`run ${runIndex}: project ${projectId}`);

  // 2. Verify the gate actually opened. A project created with consent that
  //    still reads llm_analysis_enabled=false would make every LLM stage skip,
  //    so this is checked BEFORE the scan rather than diagnosed after it.
  const gate = readLlmEnabled(projectId);
  if (!gate.enabled) {
    throw new Error(
      `run ${runIndex}: project ${projectId} has llm_analysis_consent='${gate.consent}' and ` +
        `llm_analysis_enabled=false. Every LLM stage would skip and the scan would prove nothing. ` +
        `Aborting BEFORE spending quota.`
    );
  }
  log(`run ${runIndex}: consent=${gate.consent}, llm_analysis_enabled=true`);

  // 3. Start the scan, pinning the commit so the product checks out exactly the
  //    revision the fixture guard verified.
  const startedAtMs = Date.now();
  const scanRes = await api<{ id: string; status: string }>(opts, 'POST', '/api/v1/scans', {
    projectId,
    profile: opts.profile,
    branch: 'main',
    commit: FIXTURE_PINNED_SHA,
  });
  if (scanRes.httpStatus !== 201 || !scanRes.body?.data?.id) {
    throw new Error(`run ${runIndex}: scan start failed: ${scanRes.httpStatus} ${scanRes.rawText.slice(0, 400)}`);
  }
  const scanId = scanRes.body.data.id;
  // NOTE: the status here is 'pending', never 'queued' — createScan's
  // `UPDATE scans SET status='queued'` violates chk_scans_status and is swallowed.
  // The job IS enqueued. Do not read 'pending' as "queueing failed".
  log(`run ${runIndex}: scan ${scanId} started (status=${scanRes.body.data.status})`);

  // 4. Poll.
  let status = 'pending';
  let restScan: Record<string, unknown> | null = null;
  const deadline = Date.now() + opts.timeoutMs;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10_000));
    const got = await api<Record<string, unknown>>(opts, 'GET', `/api/v1/scans/${scanId}`);
    if (got.httpStatus !== 200 || !got.body?.data) {
      log(`run ${runIndex}: poll -> ${got.httpStatus}, retrying`);
      continue;
    }
    restScan = got.body.data;
    const next = String(restScan['status'] ?? '');
    if (next !== status) {
      log(`run ${runIndex}: status ${status} -> ${next} (${Math.round((Date.now() - startedAtMs) / 1000)}s)`);
      status = next;
    }
    if (['completed', 'failed', 'cancelled'].includes(status)) break;
  }
  if (status !== 'completed') {
    throw new Error(
      `run ${runIndex}: scan ${scanId} did not complete — terminal status '${status}' after ` +
        `${Math.round((Date.now() - startedAtMs) / 1000)}s. errorMessage=${String(restScan?.['errorMessage'] ?? 'n/a')}`
    );
  }

  // 5. Read back findings (metadata, hence citationChain and exploitScenario,
  //    is served by THIS route and not by GET /api/v1/findings).
  const findingsRes = await api<{ findings?: unknown[] } | unknown[]>(
    opts,
    'GET',
    `/api/v1/scans/${scanId}/findings?status=all&limit=5000`
  );
  const rawFindings = Array.isArray(findingsRes.body?.data)
    ? (findingsRes.body!.data as unknown[])
    : ((findingsRes.body?.data as { findings?: unknown[] } | undefined)?.findings ?? []);
  const set = adaptLiveFindings(rawFindings, `live scan ${scanId} (llm-vuln-scan)`, 'llm-vuln-scan');
  log(`run ${runIndex}: ${rawFindings.length} finding(s) total, ${set.findings.length} from llm-vuln-scan`);

  // 6. Read the persisted row for the read log.
  const dbScan = readScanFromDb(scanId);

  // 7. Assert.
  const suites: AssertionSuiteResult[] = [
    runMustFindSuite(set),
    runLiveGates(set, dbScan, restScan?.['scannerResults']),
  ];
  const timing = observeTiming(dbScan);
  const verdict = overall(suites);
  for (const s of suites) process.stdout.write(renderSuite(s) + '\n\n');

  // 8. Record. NFR-SB-D002: every independent run is recorded, pass or fail.
  const runId = makeRunId(`live-proof-run${runIndex}`);
  const artifactPaths = writeRunArtifact(REPO_ROOT, {
    runId,
    kind: `live proof scan (run ${runIndex} of ${opts.runs})`,
    createdAt: new Date().toISOString(),
    context: {
      runIndex,
      projectId,
      scanId,
      profile: opts.profile,
      fixture: { sha: FIXTURE_PINNED_SHA, repoUrl: FIXTURE_REPO_URL },
      consent: gate,
      preflight: preflightContext,
      timing,
      restScanSummary: {
        score: restScan?.['score'] ?? null,
        qualityLevel: restScan?.['qualityLevel'] ?? null,
        findingsCount: restScan?.['findingsCount'] ?? null,
        duration: restScan?.['duration'] ?? null,
      },
      totalFindingsAllScanners: rawFindings.length,
      llmVulnScanFindings: set.findings.length,
    },
    suites,
    overallVerdict: verdict,
  });
  log(`run ${runIndex}: verdict ${verdict}; recorded ${artifactPaths.json}`);

  return { runIndex, projectId, scanId, verdict, timing, artifactPaths };
}

// ────────────────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const opts = parseArgs();
  log(`BRD §6 proof scan — base=${opts.base} profile=${opts.profile} runs=${opts.runs}`);

  const pf = await preflight(opts);
  for (const c of pf.checks) process.stdout.write(`  [${c.ok ? 'PASS' : 'FAIL'}] ${c.message}\n`);
  if (!pf.ok) {
    process.stderr.write('\nPREFLIGHT FAILED — no scan was started and no quota was spent.\n');
    process.exit(2);
  }
  if (opts.preflightOnly) {
    process.stdout.write('\nPREFLIGHT PASSED. --preflight-only set, so nothing was scanned.\n');
    process.exit(0);
  }

  const outcomes: RunOutcome[] = [];
  for (let i = 1; i <= opts.runs; i++) {
    outcomes.push(await doRun(opts, i, pf.context));
  }

  // AC-012 timing arm across the runs.
  const timingReport = buildTimingReport(
    REPO_ROOT,
    outcomes.map((o) => o.timing),
    resolve(REPO_ROOT, 'reports', 'brd6-proof', 'prefix-baseline.json')
  );
  process.stdout.write('\n' + '='.repeat(78) + '\nAC-012 / NFR-SB-P001 LATENCY\n' + '='.repeat(78) + '\n');
  process.stdout.write(timingReport.message + '\n\n');

  const summaryId = makeRunId('live-proof-summary');
  const { json } = writeRunArtifact(REPO_ROOT, {
    runId: summaryId,
    kind: `live proof scan summary (${opts.runs} independent runs, NFR-SB-D002)`,
    createdAt: new Date().toISOString(),
    context: {
      runs: outcomes.map((o) => ({
        runIndex: o.runIndex,
        scanId: o.scanId,
        projectId: o.projectId,
        verdict: o.verdict,
        artifact: o.artifactPaths.json,
      })),
      timingReport,
      independentRunsRecorded: outcomes.length,
      nfrSbD002Satisfied: outcomes.length >= 2,
    },
    suites: [],
    overallVerdict: outcomes.every((o) => o.verdict === 'PASS')
      ? 'PASS'
      : outcomes.some((o) => o.verdict === 'FAIL')
        ? 'FAIL'
        : 'INCOMPLETE',
  });

  process.stdout.write(`SUMMARY ARTIFACT: ${json}\n`);
  for (const o of outcomes) process.stdout.write(`  run ${o.runIndex}: ${o.verdict}  scan=${o.scanId}\n`);
  process.exit(outcomes.every((o) => o.verdict === 'PASS') ? 0 : 1);
}

main().catch((err) => {
  process.stderr.write(`\nFATAL: ${err instanceof Error ? err.stack : String(err)}\n`);
  process.exit(1);
});
