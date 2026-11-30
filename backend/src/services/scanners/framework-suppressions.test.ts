import { describe, it, expect, vi, beforeEach, beforeAll, afterAll } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  getFrameworkSuppressions, applyFrameworkSuppressions, readTargetNpmDependencies, type SuppressionMatch,
} from './framework-suppressions.js';
import type { FrameworkDetection } from '../test-generator/types.js';

// Mock logger
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

// Mock db
const mockExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: {
    execute: (...args: unknown[]) => mockExecute(...args),
  },
}));

vi.mock('drizzle-orm', () => ({
  sql: Object.assign(
    (strings: TemplateStringsArray, ...values: unknown[]) => ({
      strings,
      values,
      _tag: 'sql',
    }),
    {
      join: (items: unknown[], separator: unknown) => ({ items, separator, _tag: 'sql.join' }),
    },
  ),
}));

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeFramework(overrides: Partial<FrameworkDetection> = {}): FrameworkDetection {
  return {
    framework: 'express',
    type: 'api',
    confidence: 0.9,
    indicators: ['package.json'],
    ...overrides,
  };
}

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('Framework Suppressions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('getFrameworkSuppressions', () => {
    it('returns empty array when no frameworks detected', () => {
      const result = getFrameworkSuppressions([]);
      expect(result).toEqual([]);
    });

    it('suppresses Django ORM SQL injection false positives', () => {
      const frameworks = [makeFramework({ framework: 'django', type: 'web' })];
      const result = getFrameworkSuppressions(frameworks);

      const sqlInjection = result.find(s => s.cwePattern === 'CWE-89');
      expect(sqlInjection).toBeDefined();
      expect(sqlInjection!.framework).toBe('django');
      expect(sqlInjection!.reason).toContain('parameterized queries');
    });

    it('suppresses React JSX XSS false positives', () => {
      const frameworks = [makeFramework({ framework: 'react', type: 'web' })];
      const result = getFrameworkSuppressions(frameworks);

      const xss = result.find(s => s.cwePattern === 'CWE-79');
      expect(xss).toBeDefined();
      expect(xss!.framework).toBe('react');
      expect(xss!.reason).toContain('auto-escapes');
      expect(xss!.titlePattern).toBeDefined();
      expect(xss!.titlePattern!.test('XSS vulnerability')).toBe(true);
      expect(xss!.titlePattern!.test('Cross-Site Scripting detected')).toBe(true);
    });

    it('suppresses Express security header findings when helmet is a runtime dependency', () => {
      const frameworks = [makeFramework({ framework: 'express', type: 'api' })];
      const result = getFrameworkSuppressions(frameworks, new Set(['express', 'helmet']));

      const headers = result.find(s => s.reason.includes('helmet'));
      expect(headers).toBeDefined();
      expect(headers!.framework).toBe('express');
      expect(headers!.titlePattern).toBeDefined();
      expect(headers!.titlePattern!.test('Missing Security Header X-Frame-Options')).toBe(true);
      expect(headers!.titlePattern!.test('HSTS not enabled')).toBe(true);
      // The reason says what was checked and what was not.
      expect(headers!.reason).toBe('helmet is a runtime dependency in package.json, and helmet middleware sets these '
        + 'security headers (that the app calls app.use(helmet()) was not checked)');
    });

    // "Nothing hidden" (2026-11-15). Measured at c23d735 with vitest 4.1.10 on this
    // function: getFrameworkSuppressions([express]) returned the header rule with
    // the reason "Express + helmet middleware sets security headers (detected in
    // dependencies)" for a project with no helmet at all; no caller read the
    // dependencies. An Express app without helmet sends none of these headers.
    it('does NOT suppress Express header findings when helmet is not a dependency, or the dependencies are unknown', () => {
      const frameworks = [makeFramework({ framework: 'express', type: 'api' })];
      expect(getFrameworkSuppressions(frameworks, new Set(['express']))).toEqual([]);
      expect(getFrameworkSuppressions(frameworks, null)).toEqual([]);
      expect(getFrameworkSuppressions(frameworks)).toEqual([]);
    });

    it('does NOT suppress findings for unrecognized frameworks', () => {
      const frameworks = [makeFramework({ framework: 'unknown-framework', type: 'web' })];
      const result = getFrameworkSuppressions(frameworks);
      expect(result).toEqual([]);
    });

    it('handles multiple frameworks in same project', () => {
      const frameworks = [
        makeFramework({ framework: 'django', type: 'web' }),
        makeFramework({ framework: 'react', type: 'web' }),
      ];
      const result = getFrameworkSuppressions(frameworks);

      const djangoRules = result.filter(s => s.framework === 'django');
      const reactRules = result.filter(s => s.framework === 'react');

      expect(djangoRules.length).toBe(3); // SQL injection, CSRF, XSS
      expect(reactRules.length).toBe(1);  // XSS
    });

    it('returns correct suppression reason for each framework', () => {
      const frameworks = [makeFramework({ framework: 'rails', type: 'web' })];
      const result = getFrameworkSuppressions(frameworks);

      const sqlInj = result.find(s => s.cwePattern === 'CWE-89');
      expect(sqlInj!.reason).toContain('ActiveRecord');

      const csrf = result.find(s => s.cwePattern === 'CWE-352');
      expect(csrf!.reason).toContain('protect_from_forgery');

      const xss = result.find(s => s.cwePattern === 'CWE-79');
      expect(xss!.reason).toContain('ERB templates');
    });

    it('handles frameworks with name field instead of framework field', () => {
      // The code reads (f.name || f.framework).toLowerCase()
      const frameworks = [makeFramework({ framework: 'something', name: 'django', type: 'web' })];
      const result = getFrameworkSuppressions(frameworks);

      const djangoRules = result.filter(s => s.framework === 'django');
      expect(djangoRules.length).toBe(3);
    });

    it('handles case-insensitive framework matching', () => {
      const frameworks = [makeFramework({ framework: 'Django', type: 'web' })];
      const result = getFrameworkSuppressions(frameworks);

      const djangoRules = result.filter(s => s.framework === 'django');
      expect(djangoRules.length).toBe(3);
    });
  });

  describe('applyFrameworkSuppressions', () => {
    it('returns 0 when suppressions array is empty', async () => {
      const result = await applyFrameworkSuppressions('scan-1', 'proj-1', []);
      expect(result).toBe(0);
      expect(mockExecute).not.toHaveBeenCalled();
    });

    it('executes UPDATE query for each suppression rule', async () => {
      mockExecute.mockResolvedValue({ rows: [{ id: 'f-1' }, { id: 'f-2' }] });

      const suppressions: SuppressionMatch[] = [{
        framework: 'django',
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'Django ORM uses parameterized queries',
      }];

      const result = await applyFrameworkSuppressions('scan-1', 'proj-1', suppressions);

      expect(result).toBe(2);
      expect(mockExecute).toHaveBeenCalledTimes(1);
    });

    // Owner's ruling 2026-11-15: annotate only. The statement writes a note and leaves the status alone.
    it('writes metadata.frameworkNote and does not change the status or the dismissal fields', async () => {
      mockExecute.mockResolvedValue({ rows: [{ id: 'f-1' }] });
      await applyFrameworkSuppressions('scan-1', 'proj-1', [{ framework: 'django', cwePattern: 'CWE-89', titlePattern: /sql.?injection/i, reason: 'Django ORM uses parameterized queries by default' }]);
      const statement = JSON.stringify(mockExecute.mock.calls[0][0]);
      expect(statement).toContain('frameworkNote');
      expect(statement).toContain('Framework default, django: Django ORM uses parameterized queries by default. This is the framework');
      expect(statement).toContain("f.status = 'open'"); // only open findings are annotated
      expect(statement).not.toContain('false_positive');
      expect(statement).not.toContain('dismissed_reason');
      expect(statement).not.toContain('dismissed_at');
      expect(statement).not.toMatch(/SET\s+status/);
    });

    it('a rule with only a rule pattern is skipped: it would match every open finding', async () => {
      const result = await applyFrameworkSuppressions('scan-1', 'proj-1', [{ framework: 'x', rulePattern: /B608/, reason: 'r' }]);
      expect(result).toBe(0);
      expect(mockExecute).not.toHaveBeenCalled();
    });

    it('skips rules with no CWE, title, or rule pattern', async () => {
      const suppressions: SuppressionMatch[] = [{
        framework: 'custom',
        reason: 'No patterns defined',
        // No cwePattern, titlePattern, or rulePattern
      }];

      const result = await applyFrameworkSuppressions('scan-1', 'proj-1', suppressions);

      expect(result).toBe(0);
      expect(mockExecute).not.toHaveBeenCalled();
    });

    it('accumulates total suppressed across multiple rules', async () => {
      mockExecute
        .mockResolvedValueOnce({ rows: [{ id: 'f-1' }] })
        .mockResolvedValueOnce({ rows: [{ id: 'f-2' }, { id: 'f-3' }] });

      const suppressions: SuppressionMatch[] = [
        {
          framework: 'django',
          cwePattern: 'CWE-89',
          reason: 'Parameterized queries',
        },
        {
          framework: 'django',
          cwePattern: 'CWE-352',
          reason: 'Built-in CSRF',
        },
      ];

      const result = await applyFrameworkSuppressions('scan-1', 'proj-1', suppressions);

      expect(result).toBe(3);
      expect(mockExecute).toHaveBeenCalledTimes(2);
    });

    it('returns 0 when no findings match the suppression rules', async () => {
      mockExecute.mockResolvedValue({ rows: [] });

      const suppressions: SuppressionMatch[] = [{
        framework: 'react',
        cwePattern: 'CWE-79',
        titlePattern: /xss/i,
        reason: 'React auto-escapes',
      }];

      const result = await applyFrameworkSuppressions('scan-1', 'proj-1', suppressions);

      expect(result).toBe(0);
    });
  });
});

// readTargetNpmDependencies reads the real file system (2026-11-15, node 26.10.0).
describe('readTargetNpmDependencies', () => {
  let base: string;
  beforeAll(() => { base = mkdtempSync(path.join(tmpdir(), 'ch-fw-deps-')); });
  afterAll(() => { if (base) rmSync(base, { recursive: true, force: true }); });

  const target = (name: string, pkg?: string): string => {
    const dir = path.join(base, name);
    mkdirSync(dir, { recursive: true });
    if (pkg !== undefined) writeFileSync(path.join(dir, 'package.json'), pkg);
    return dir;
  };

  it('returns the runtime dependencies only (devDependencies are not runtime code)', async () => {
    const dir = target('dev-only', JSON.stringify({ dependencies: { express: '^4' }, devDependencies: { helmet: '^7' } }));
    const deps = await readTargetNpmDependencies(dir);
    expect([...(deps ?? [])]).toEqual(['express']);
    expect(getFrameworkSuppressions([makeFramework()], deps)).toEqual([]);
  });

  it('with helmet in dependencies the Express header rule applies', async () => {
    const dir = target('with-helmet', JSON.stringify({ dependencies: { express: '^4', helmet: '^7' } }));
    const deps = await readTargetNpmDependencies(dir);
    expect(getFrameworkSuppressions([makeFramework()], deps).map((s) => s.framework)).toEqual(['express']);
  });

  it('null without a readable package.json: missing, not JSON, or a symlink (not followed)', async () => {
    expect(await readTargetNpmDependencies(target('none'))).toBeNull();
    expect(await readTargetNpmDependencies(target('bad', '{not json'))).toBeNull();
    const real = target('real', JSON.stringify({ dependencies: { helmet: '^7' } }));
    const linked = target('linked');
    symlinkSync(path.join(real, 'package.json'), path.join(linked, 'package.json'));
    expect(await readTargetNpmDependencies(linked)).toBeNull();
  });

  it('an empty set when package.json has no dependencies object', async () => {
    expect([...((await readTargetNpmDependencies(target('nodeps', '{"name":"x"}'))) ?? ['missing'])]).toEqual([]);
  });
});
