/**
 * A project's own settings for the steps that run its Python tests (pytest, mutmut, hypothesis).
 * Owner ruling 2026-11-29 (scanner-failures RESULT.md, decisions 2 and 6):
 *
 *  - Extras: a test run installs the project with the extras `test`, `tests`, `testing`, `dev`
 *    (python-env.ts TEST_EXTRAS). A project can name more (bulletproof-compliance's tests need
 *    `server`, which its own CI installs: `pip install -e ".[server,mcp,dev]"`). Stored in
 *    `projects.python_test_extras` (migration 031), set through PATCH /projects/:id.
 *  - pytest's step limit: 600 s unless the project sets another, at most 1800 s
 *    (bulletproof-validation-gate's suite takes 723 s). The pipeline's per-scanner limit for pytest
 *    is that limit plus {@link PYTEST_PIPELINE_MARGIN_SECONDS}, so the step's own limit fires first.
 *
 * The same bounds are enforced three times: by the API ({@link pythonTestExtrasSchema},
 * {@link pytestTimeoutSecondsSchema}), by the database (migration 031's CHECK constraints), and
 * where the values are used ({@link testExtrasFor}, {@link pytestStepSeconds}).
 */
import { z } from 'zod';

/** The extras every test run asks for; pip installs those the project declares and warns about the rest. */
export const DEFAULT_TEST_EXTRAS: readonly string[] = ['test', 'tests', 'testing', 'dev'];
/** At most this many extras a project names in addition to {@link DEFAULT_TEST_EXTRAS}. */
export const MAX_PROJECT_TEST_EXTRAS = 8;
/** The longest extra name accepted. */
export const MAX_EXTRA_NAME_LENGTH = 64;
/**
 * A valid extra name: PEP 508's identifier (`^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$`, case-insensitive),
 * bounded to {@link MAX_EXTRA_NAME_LENGTH} characters. Nothing a shell, a pip requirement or an extras list
 * reads as syntax (`,`, `]`, spaces, quotes) can be in one.
 */
export const PYTHON_EXTRA_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$/;

/** pytest's step limit when the project sets none. */
export const PYTEST_TIMEOUT_DEFAULT_SECONDS = 600;
/** The shortest step limit a project can set. */
export const PYTEST_TIMEOUT_MIN_SECONDS = 60;
/** The longest step limit a project can set. */
export const PYTEST_TIMEOUT_MAX_SECONDS = 1800;
/** The pipeline's limit for the pytest scanner is the step's limit plus this (600 + 120 = the former 720 s). */
export const PYTEST_PIPELINE_MARGIN_SECONDS = 120;

/** The API's check of `pythonTestExtras`: valid names only, at most {@link MAX_PROJECT_TEST_EXTRAS}. */
export const pythonTestExtrasSchema = z
  .array(z.string().max(MAX_EXTRA_NAME_LENGTH).regex(PYTHON_EXTRA_NAME, 'not a valid Python extra name (PEP 508)'))
  .max(MAX_PROJECT_TEST_EXTRAS);

/** The API's check of `pytestTimeoutSeconds`: whole seconds within the bounds. */
export const pytestTimeoutSecondsSchema = z.number().int().min(PYTEST_TIMEOUT_MIN_SECONDS).max(PYTEST_TIMEOUT_MAX_SECONDS);

/** PEP 685's normalized form of an extra name: lower case, every run of `-`, `_`, `.` one `-`. */
function normalizeExtra(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

/**
 * The extras a test run installs: {@link DEFAULT_TEST_EXTRAS}, then the project's own, each once
 * (compared in PEP 685's normalized form). Throws when the project's list is not what the API and
 * the database accept: such a value never reaches a pip command.
 */
export function testExtrasFor(projectExtras?: readonly string[] | null): string[] {
  const extra = projectExtras ?? [];
  if (extra.length > MAX_PROJECT_TEST_EXTRAS) {
    throw new Error(`The project names ${extra.length} test-run extras; at most ${MAX_PROJECT_TEST_EXTRAS} are accepted.`);
  }
  const out = [...DEFAULT_TEST_EXTRAS];
  const seen = new Set(out.map(normalizeExtra));
  for (const name of extra) {
    if (typeof name !== 'string' || !PYTHON_EXTRA_NAME.test(name)) {
      throw new Error('The project\'s test-run extras hold a name that is not a valid Python extra name (PEP 508).');
    }
    if (seen.has(normalizeExtra(name))) continue;
    seen.add(normalizeExtra(name));
    out.push(name);
  }
  return out;
}

/** pytest's step limit in seconds: the project's own when it is a whole number within the bounds, else the default. */
export function pytestStepSeconds(projectSeconds?: number | null): number {
  return typeof projectSeconds === 'number' && Number.isInteger(projectSeconds)
    && projectSeconds >= PYTEST_TIMEOUT_MIN_SECONDS && projectSeconds <= PYTEST_TIMEOUT_MAX_SECONDS
    ? projectSeconds
    : PYTEST_TIMEOUT_DEFAULT_SECONDS;
}

/**
 * The pipeline's limit for the pytest scanner: the step's limit plus the margin, never below
 * `baseMs` (the operator's SCANNER_TIMEOUT_MS). With the defaults this is the former 720 s.
 */
export function pytestPipelineTimeoutMs(projectSeconds: number | null | undefined, baseMs: number): number {
  return Math.max(baseMs, (pytestStepSeconds(projectSeconds) + PYTEST_PIPELINE_MARGIN_SECONDS) * 1000);
}
