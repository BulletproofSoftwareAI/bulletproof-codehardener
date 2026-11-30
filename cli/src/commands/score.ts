import { apiRequest, printJson, scoreBar } from '../api.js';
import { evaluateGate, applyGate, type GateResult } from '../verdict.js';

interface ScoreOptions {
  url: string;
  apiKey?: string;
  json?: boolean;
  failOn: string;
}

/**
 * The analyzer-coverage assessment served beside the score (INC-F / INC-G).
 * Structural mirror of the backend's `AttestedCoverage`; only the fields this
 * caveat reads are declared.
 */
export interface CoverageState {
  evaluated: boolean;
  totalScanners: number;
  gapCount: number;
  ceiling: number | null;
  ceilingApplied: boolean;
  explanation: string;
}

/**
 * Print the coverage caveat, or nothing when there is nothing to say.
 *
 * THREE DISTINGUISHABLE STATES, the same contract the dashboard's ScoreGauge and
 * the markdown report use:
 *   `undefined` — an older backend that does not serve coverage. Say nothing
 *                 rather than inventing a reassurance OR an alarm.
 *   `null`      — never computed (the project has no completed scan).
 *   `{…}`       — computed; `evaluated: false` means no coverage data was
 *                 supplied, so enforcement was impossible.
 *
 * Exported for the unit test. Only claims a cap when `ceilingApplied` is true —
 * that field exists precisely so a caller cannot assert a reduction that did not
 * happen.
 */
export function printCoverage(coverage: CoverageState | null | undefined): void {
  if (coverage === undefined || coverage === null) return;

  if (!coverage.evaluated) {
    console.log(`Coverage: NOT EVALUATED — this score is not coverage-verified. ${coverage.explanation}`);
    return;
  }
  if (coverage.gapCount === 0) {
    console.log(`Coverage: all ${coverage.totalScanners} analyzers accounted for`);
    return;
  }
  const cap = coverage.ceilingApplied && coverage.ceiling !== null
    ? ` — score capped at ${coverage.ceiling}`
    : '';
  console.log(`Coverage: ${coverage.gapCount} of ${coverage.totalScanners} analyzers did not run${cap}`);
  console.log(`          ${coverage.explanation}`);
}

export async function scoreCommand(projectId: string | undefined, opts: ScoreOptions): Promise<void> {
  // Computed inside the try, APPLIED outside it.
  //
  // `applyGate` calls `process.exit`, and `process.exit` is observable as a
  // thrown control-flow signal under a test harness (and under anything that
  // patches it). Applying it inside the try meant the catch below immediately
  // swallowed the deliberate gate failure and re-reported it as a transport
  // "Error:" — the same shape of mistake `netlify.ts` documents at its own gate,
  // where `failBuild` throws and the catch ate it.
  let gate: GateResult | null = null;

  try {
    // If no projectId, get the first project
    let targetProjectId = projectId;

    if (!targetProjectId) {
      const projects = await apiRequest('GET', '/projects', {
        url: opts.url,
        apiKey: opts.apiKey,
      }) as Record<string, any>;

      const projectList = projects.data?.data || projects.data || [];
      if (projectList.length === 0) {
        console.error('No projects found. Run a scan first.');
        process.exit(1);
      }
      targetProjectId = projectList[0].id;
    }

    const result = await apiRequest('GET', `/projects/${targetProjectId}/stats`, {
      url: opts.url,
      apiKey: opts.apiKey,
    }) as Record<string, any>;

    const stats = result.data;

    // `--json` chooses a RENDERING, not whether the verdict counts, so this is
    // no longer an early return — the gate below runs for both modes.
    if (opts.json) {
      printJson(result);
    } else {
    console.log(`Project: ${stats.name || targetProjectId}`);

    // INC-G. `score` is `null` when the project has NO COMPLETED SCAN — never
    // computed, which is a different fact from a low number. A score bar at zero
    // is a CLAIM ("we assessed you and you scored nothing"), so an unscored
    // project must not render one.
    //
    // Until INC-G this whole block was dead: the endpoint returned snake_case
    // SQL columns and every key read here was `undefined`, so `ch score` printed
    // `Score: 0/1000` and `Risk: unknown` for every project, always.
    if (stats.score === undefined) {
      // An older backend that does not serve `score` at all. NOT the same fact
      // as "no completed scan", and saying so would misattribute the cause to
      // the user's project instead of to the API build they are talking to.
      // Caught during live back-compat testing against a HEAD-shaped response,
      // where the first draft of this branch said "no completed scan yet" about
      // a project with 21 of them.
      console.log(`Score:   not reported by this API build (upgrade the server to see it)`);
    } else if (stats.score === null) {
      console.log(`Score:   not scored — no completed scan yet`);
    } else {
      console.log(`Score:   ${scoreBar(stats.score)}`);
      console.log(`Risk:    ${stats.riskLevel || 'unknown'}`);
    }

    // THE COVERAGE STATE, not a bare number. A quality score that omits
    // analyzers is not the same claim as one that does not, and the terminal is
    // where a developer decides whether to ship. Every word is SERVED by the
    // backend's single classifier — the CLI derives nothing.
    printCoverage(stats.coverage);

    if (stats.findings) {
      console.log(`Open:    ${stats.findings.critical || 0} critical, ${stats.findings.high || 0} high, ${stats.findings.medium || 0} medium, ${stats.findings.low || 0} low`);
    }
    if (stats.lastScanAt) {
      console.log(`Last scan: ${new Date(stats.lastScanAt).toLocaleString()}`);
    }

    }

    // ---- the gate, scoped to what this command can honestly judge -----------
    //
    // DELIBERATELY NOT FIRED when `score` is `undefined` or `null`. Those are
    // "this API build does not serve a score" and "this project has no completed
    // scan" respectively — neither is a scan that assessed nothing, and failing
    // a fresh project for never having been scanned would make the terminal
    // verdict mean something it does not. Only a project that HAS a scored scan
    // can carry the terminal `unknown` reading, and that is the case gated here.
    if (stats.score !== undefined && stats.score !== null) {
      gate = evaluateGate(stats.riskLevel, stats.findings, opts.failOn ?? 'never');
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }

  if (gate) applyGate(gate);
}
