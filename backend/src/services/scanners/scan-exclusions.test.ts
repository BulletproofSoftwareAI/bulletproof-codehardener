import { describe, it, expect } from 'vitest';
import {
  ROOT_EXCLUDED_DIRS,
  SCAN_TARGET,
  assertSafeDirName,
  findExcludeArgs,
  semgrepExcludeArgs,
} from './scan-exclusions.js';

describe('scan-exclusions', () => {
  describe('semgrepExcludeArgs', () => {
    it('anchors to the scan root with ./ instead of a bare basename', () => {
      expect(semgrepExcludeArgs(['reports'])).toEqual(['--exclude=./reports']);
    });

    /**
     * The regression this whole module exists to prevent. Verified against the
     * real semgrep binary in the scanner image: `--exclude=reports` excludes BOTH
     * `<root>/reports/` and `<root>/backend/src/services/reports/`, silently
     * dropping 12 tracked source files from SAST coverage. `--exclude=./reports`
     * excludes only the former.
     */
    it('never emits a bare basename pattern', () => {
      for (const arg of semgrepExcludeArgs()) {
        expect(arg).toMatch(/^--exclude=\.\//);
        expect(arg).not.toBe('--exclude=reports');
      }
    });

    it('covers every configured root exclusion', () => {
      expect(semgrepExcludeArgs()).toHaveLength(ROOT_EXCLUDED_DIRS.length);
    });
  });

  describe('findExcludeArgs', () => {
    it('emits an absolute, root-anchored -not -path term', () => {
      expect(findExcludeArgs('/scan-target', ['reports'])).toBe(
        "-not -path '/scan-target/reports/*' ",
      );
    });

    it('does not emit a wildcard-prefixed pattern that would match nested dirs', () => {
      const out = findExcludeArgs('/scan-target', ['reports']);
      // `*/reports/*` would also exclude backend/src/services/reports.
      expect(out).not.toContain("'*/reports/");
      expect(out).toContain(`'${SCAN_TARGET}/reports/`);
    });

    it('returns an empty string when there is nothing to exclude', () => {
      expect(findExcludeArgs('/scan-target', [])).toBe('');
    });

    it('ends with a space so it concatenates into existing command templates', () => {
      expect(findExcludeArgs()).toMatch(/ $/);
    });
  });

  describe('assertSafeDirName', () => {
    it('accepts plain path segments', () => {
      expect(assertSafeDirName('reports')).toBe('reports');
      expect(assertSafeDirName('.cache')).toBe('.cache');
    });

    it.each([
      ['a/b', 'path separator'],
      ['..', 'traversal'],
      ['.', 'self'],
      ['*', 'glob'],
      ["a'; rm -rf /", 'shell metacharacters'],
      ['', 'empty'],
      ['$(id)', 'command substitution'],
    ])('rejects %s (%s)', (bad) => {
      expect(() => assertSafeDirName(bad)).toThrow(/Unsafe scan-exclusion directory name/);
    });

    it('is enforced through the public builders, not just directly', () => {
      expect(() => semgrepExcludeArgs(['../etc'])).toThrow(/Unsafe/);
      expect(() => findExcludeArgs('/scan-target', ["x'; id; '"])).toThrow(/Unsafe/);
    });
  });
});
