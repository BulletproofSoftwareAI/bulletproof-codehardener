/**
 * A project's test-run settings (owner ruling 2026-11-29, scanner decisions 2 and 6): the extras a
 * Python test run installs, and pytest's step limit, with the bounds the API, the database
 * (migration 031) and the adapters share.
 */
import { describe, it, expect } from 'vitest';
import {
  DEFAULT_TEST_EXTRAS, PYTEST_TIMEOUT_DEFAULT_SECONDS, PYTEST_TIMEOUT_MAX_SECONDS, pytestPipelineTimeoutMs, pytestStepSeconds,
  pytestTimeoutSecondsSchema, pythonTestExtrasSchema, testExtrasFor,
} from './test-run-settings.js';

describe('test-run extras', () => {
  it('default: test, tests, testing, dev and nothing else', () => {
    expect(testExtrasFor()).toEqual(['test', 'tests', 'testing', 'dev']);
    expect(testExtrasFor(null)).toEqual([...DEFAULT_TEST_EXTRAS]);
    expect(testExtrasFor([])).toEqual([...DEFAULT_TEST_EXTRAS]);
  });

  it('a project names more (bulletproof-compliance: server): appended after the defaults, each once in PEP 685 form', () => {
    expect(testExtrasFor(['server'])).toEqual(['test', 'tests', 'testing', 'dev', 'server']);
    expect(testExtrasFor(['server', 'mcp', 'Server', 'DEV', 'a.b_c-d', 'a-b-c-d'])).toEqual(['test', 'tests', 'testing', 'dev', 'server', 'mcp', 'a.b_c-d']);
  });

  it('a name that is not PEP 508, or a ninth name, never reaches pip: it throws (negative control)', () => {
    for (const bad of ['server]', 'a b', 'x,y', '-x', 'x-', '', '$(id)', "a'b", 'a'.repeat(65)]) {
      expect(() => testExtrasFor([bad]), bad).toThrow(/not a valid Python extra name/);
    }
    expect(() => testExtrasFor(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'])).toThrow(/at most 8/);
    expect(testExtrasFor(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'])).toHaveLength(12);
  });

  it('the API schema accepts exactly what testExtrasFor accepts', () => {
    expect(pythonTestExtrasSchema.safeParse(['server', 'mcp']).success).toBe(true);
    expect(pythonTestExtrasSchema.safeParse(['a'.repeat(64)]).success).toBe(true);
    expect(pythonTestExtrasSchema.safeParse([]).success).toBe(true);
    expect(pythonTestExtrasSchema.safeParse(['a'.repeat(65)]).success).toBe(false);
    expect(pythonTestExtrasSchema.safeParse(['server];rm -rf /']).success).toBe(false);
    expect(pythonTestExtrasSchema.safeParse(['x,y']).success).toBe(false);
    expect(pythonTestExtrasSchema.safeParse(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i']).success).toBe(false);
    expect(pythonTestExtrasSchema.safeParse('server').success).toBe(false);
  });
});

describe('pytest step limit', () => {
  it('600 s unless the project sets a whole number from 60 to 1800', () => {
    expect(pytestStepSeconds()).toBe(600);
    expect(pytestStepSeconds(null)).toBe(PYTEST_TIMEOUT_DEFAULT_SECONDS);
    expect(pytestStepSeconds(900)).toBe(900);
    expect(pytestStepSeconds(60)).toBe(60);
    expect(pytestStepSeconds(1800)).toBe(PYTEST_TIMEOUT_MAX_SECONDS);
    // Out of bounds (never stored: API and database refuse it) is the default, never the value.
    for (const v of [59, 1801, 900.5, -1, Number.NaN, Number.POSITIVE_INFINITY]) expect(pytestStepSeconds(v), String(v)).toBe(600);
  });

  it('the API schema: whole seconds from 60 to 1800', () => {
    for (const v of [60, 600, 1800]) expect(pytestTimeoutSecondsSchema.safeParse(v).success).toBe(true);
    for (const v of [59, 1801, 600.5, '600']) expect(pytestTimeoutSecondsSchema.safeParse(v).success).toBe(false);
  });

  it('the pipeline\'s limit for pytest is the step limit + 120 s, never below SCANNER_TIMEOUT_MS', () => {
    expect(pytestPipelineTimeoutMs(undefined, 720_000)).toBe(720_000);
    expect(pytestPipelineTimeoutMs(1500, 720_000)).toBe(1_620_000);
    expect(pytestPipelineTimeoutMs(1800, 720_000)).toBe(1_920_000);
    expect(pytestPipelineTimeoutMs(60, 720_000)).toBe(720_000);
    expect(pytestPipelineTimeoutMs(undefined, 5_000)).toBe(720_000);
    expect(pytestPipelineTimeoutMs(5000, 720_000)).toBe(720_000);
  });
});
