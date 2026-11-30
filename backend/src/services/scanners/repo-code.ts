/**
 * Scanners that execute the scanned repository's own code, and the two
 * conditions under which they do.
 *
 * ── Why this is off by default ───────────────────────────────────────────────
 * An npm `postinstall`, a test suite, a `conftest.py`, a Makefile, a locustfile
 * or an artillery processor is code the repository's author wrote. So these
 * steps run only when the operator sets REPO_CODE_OPT_IN to exactly `1`.
 * Without it each scanner below returns a LOUD skip,
 * `skipReason: 'repo_code_not_opted_in'` (a coverage gap in quality-score.ts,
 * never a clean result), whose hint names the variable.
 *
 * ── Where it runs: never in the scanner ──────────────────────────────────────
 * Until 0.2.1 such a step ran in the scanner container as the scanner's own
 * user, where it could read the worker's environment through /proc, the
 * llm-runner token files and the signing key, reach the database, Redis and the
 * backend, and leave a process behind that changed a later scan (measured: a
 * nuclei config planted by a `postinstall`). The per-run home, the environment
 * allow-list and the end-of-run sweep narrowed that; they could not close it.
 *
 * Since 0.2.2 the step runs in the `repo-runner` container, which holds no
 * secret and has no route to any service (docs/security/repo-code-isolation.md,
 * repo-code-isolation.ts, spawn/chokepoint.ts). The opt-in alone is therefore
 * not enough: {@link repoCodeAllowed} is true only when the operator opted in
 * AND the runner holds a session for the scan in progress. With the opt-in but
 * no usable runner, each scanner returns the other loud skip,
 * `skipReason: 'repo_code_isolation_unavailable'`. Nothing falls back to
 * running the step in the scanner.
 *
 * Each scanner calls {@link repoCodeGate} after its own applicability checks
 * (and after extendedImageGate) and before the first step that runs repository
 * code, as extendedImageGate is called.
 */
import type { ScannerResult } from '../../types/index.js';
import { repoCodeIsolationReady, repoCodeIsolationSkip } from './repo-code-isolation.js';

/** The operator opt-in, exactly `1`: run steps that execute the scanned repository's code. */
export const REPO_CODE_OPT_IN = 'CODEHARDENER_RUN_REPO_CODE';

/** The skip's own words, quoted in every hint and in the README. */
export const REPO_CODE_SKIP_TEXT = `skipped: runs repository code; opt-in with ${REPO_CODE_OPT_IN}=1`;

/**
 * Scanner name (as in SCANNER_MAP) -> the repository code it runs. Every
 * adapter that runs code from the scanned repository is here and calls
 * repoCodeGate before doing so (repo-code.test.ts pins both).
 */
export const REPO_CODE_SCANNERS = {
  jest: "`npm install` (the repository's lifecycle scripts) and its Jest test suite",
  c8: "the repository's Jest test suite, under coverage",
  stryker: "`npm install` (lifecycle scripts) and the repository's test suite, once per mutant",
  'fast-check': "the repository's property tests (Jest)",
  knip: "`npm install` (lifecycle scripts) and the repository's config files, which knip loads as code",
  pytest: "`pip install` of the repository (setup.py, build backends) and its pytest suite (conftest.py)",
  hypothesis: "the repository's pytest suite (conftest.py)",
  mutmut: "`pip install` of the repository's declared dependencies (setup.py, build backends) and its pytest suite, once per mutant",
  pitest: "the repository's Maven or Gradle build (plugins, ./gradlew) and its tests",
  aflpp: "the repository's CMake/Makefile build, then the binary it builds",
  artillery: "the repository's artillery config, including its JavaScript processor",
  locust: "the repository's locustfile (Python)",
  backstop: "the repository's backstop.json, including its onBefore/onReady scripts",
  playwright: "the repository's Playwright test suite",
  phpstan: "the repository's PHPStan config (bootstrap files, extensions)",
  cdxgen: "the package managers and build tools cdxgen runs in the repository (npm, pip, Maven, Gradle)",
  'license-finder': "the package managers LicenseFinder runs in the repository (Bundler evaluates the Gemfile; Gradle, Maven), and `pip install` of a Python project's declared dependencies (setup.py, build backends) for it to list",
  newman: "the repository's Postman collection, including its pre-request and test scripts",
  conftest: "the repository's own Rego policies (which can make HTTP requests)",
  checkov: "the repository's .checkov.yaml, which can load Python checks from the repository",
  pa11y: "the repository's .pa11yci, whose `runners` and `reporters` pa11y-ci loads with require()",
  libyear: "its npm leg (`npm install` of the dependencies the repository's package.json names, in a private directory); its Python leg installs and runs nothing (it reads the pinned versions and asks pypi.org for release dates) and is not gated",
  restler: "the Python grammar RESTler generates from the repository's API spec, which its fuzzer imports and runs",
} as const;

export type RepoCodeScanner = keyof typeof REPO_CODE_SCANNERS;

/** True when the operator opted in (exactly `1`). On its own this runs nothing: see {@link repoCodeAllowed}. */
export function repoCodeOptedIn(): boolean {
  return process.env[REPO_CODE_OPT_IN] === '1';
}

/**
 * True when repository code may run NOW: the operator opted in, and the
 * repo-runner holds a session for the scan in progress (repo-code-isolation.ts).
 * Everything that decides whether to run repository code asks this, the
 * chokepoint included, so "opted in but no runner" behaves as "not opted in".
 */
export function repoCodeAllowed(): boolean {
  return repoCodeOptedIn() && repoCodeIsolationReady();
}

/** The loud skip for `scanner`: not opted in, or opted in with no usable repo-runner. */
export function repoCodeSkip(scanner: RepoCodeScanner, startTime: number): ScannerResult {
  if (repoCodeOptedIn() && !repoCodeIsolationReady()) {
    return repoCodeIsolationSkip(scanner, REPO_CODE_SCANNERS[scanner], startTime);
  }
  return {
    scanner,
    success: true,
    skipped: true,
    skipReason: 'repo_code_not_opted_in',
    skipHint:
      `${REPO_CODE_SKIP_TEXT}. This scanner runs ${REPO_CODE_SCANNERS[scanner]}. ` +
      'Enabling it runs untrusted code from the scanned repository. That code runs in the repo-runner container, never in the scanner: ' +
      'it holds none of the scanner\'s secrets and reaches only the package indexes its egress proxy allows. ' +
      'Start the runner with `docker compose --profile repo-code up -d` (docs/security/repo-code-isolation.md).',
    findings: [],
    duration: Date.now() - startTime,
    rawOutput: `${scanner} NOT RUN: ${REPO_CODE_SKIP_TEXT}`,
  };
}

/**
 * Call after the scanner's own applicability checks and before the first step
 * that runs repository code. Returns the loud skip unless the operator opted
 * in and the repo-runner is ready for this scan, else `null` (run it).
 */
export function repoCodeGate(scanner: RepoCodeScanner, startTime: number): ScannerResult | null {
  return repoCodeAllowed() ? null : repoCodeSkip(scanner, startTime);
}
