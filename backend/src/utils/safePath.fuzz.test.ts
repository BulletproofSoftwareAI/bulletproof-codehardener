import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import path from 'path';
import { safePath } from './safePath.js';

/**
 * Property-based fuzzing of the path-confinement guard.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * OpenSSF Scorecard's Fuzzing check scored 0/10, "project is not fuzzed". For
 * TypeScript the check is satisfied by property-based testing with `fast-check`
 * (scorecard `checks/raw/fuzzing.go`, `languageFuzzSpecs[TypeScript]`), which is
 * the right technique for this file regardless of the score: `safePath` is a
 * total function over strings whose contract is a single invariant, and example
 * tests can only ever assert the traversal shapes someone thought of.
 *
 * It earned its place on the first run. The original implementation checked
 * confinement with `resolved.startsWith(path.resolve(baseDir))` — a bare string
 * prefix, which does not respect path separators — and this suite shrank the
 * counterexample to `safePath('/app', '/app-evil/x')` RETURNING `/app-evil/x`.
 * Every sibling directory whose name begins with the base name was reachable
 * through a guard whose entire job is to make that impossible. See the note in
 * `safePath.ts` for the call sites that were exposed.
 *
 * ── HOW THE ORACLE AVOIDS RESTATING THE IMPLEMENTATION ───────────────────────
 * A test that re-derives confinement with `startsWith` would have agreed with the
 * bug. Containment is judged with `path.relative(base, result)` instead: the
 * result is inside `base` only if the relative path neither escapes upward
 * (`..`) nor is absolute. That is a different mechanism from the one under test,
 * so the two can disagree — which is what a test is for.
 */

/** True when `candidate` is `base` itself or lies underneath it. */
function isContained(base: string, candidate: string): boolean {
  const rel = path.relative(path.resolve(base), candidate);
  if (rel === '') return true;
  if (path.isAbsolute(rel)) return false;
  return rel !== '..' && !rel.startsWith(`..${path.sep}`);
}

/**
 * Absolute base directories. Includes the root and a base with a sibling-prefix
 * hazard (`/app` next to `/app-evil`), because that is the shape the original
 * implementation mishandled.
 */
const baseDirArb = fc.constantFrom(
  '/app',
  '/app/data',
  '/data/scan',
  '/scan-target',
  '/tmp/clone',
  '/',
);

/**
 * Adversarial segments. `fc.string()` alone almost never produces `..`, so the
 * traversal vocabulary is supplied explicitly and then MIXED with free-form
 * strings — the constants find the known shapes, the free-form strings find the
 * ones nobody enumerated.
 */
const segmentArb = fc.oneof(
  {
    weight: 3,
    arbitrary: fc.constantFrom(
      '..',
      '../',
      '../..',
      '../etc/passwd',
      './..',
      '.',
      '',
      '/',
      '/etc/passwd',
      '/app-evil/secret.md',
      '../app-evil/secret.md',
      '../scan-backup/x',
      '-evil/secret.md',
      'a/../../b',
      'nested/../../../escape',
      'legit.md',
      'sub/dir/file.txt',
      '..\\windows-style',
      ' truncated',
    ),
  },
  { weight: 1, arbitrary: fc.string() },
  { weight: 2, arbitrary: fc.string({ unit: fc.constantFrom('.', '/', 'a', '..', 'b') }) },
);

describe('safePath confinement (property-based)', () => {
  it('never returns a path outside the base directory', () => {
    fc.assert(
      fc.property(baseDirArb, fc.array(segmentArb, { maxLength: 6 }), (baseDir, segments) => {
        let result: string;
        try {
          result = safePath(baseDir, ...segments);
        } catch {
          // Rejecting is always a sound outcome — the invariant is about what it
          // RETURNS. A guard is allowed to be conservative; it is not allowed to
          // hand back an escaping path.
          return true;
        }
        expect(
          isContained(baseDir, result),
          `safePath(${JSON.stringify(baseDir)}, ...${JSON.stringify(segments)}) ` +
            `returned ${JSON.stringify(result)}, which is outside the base directory`,
        ).toBe(true);
        return true;
      }),
      { numRuns: 2000 },
    );
  });

  it('returns an absolute, normalised path whenever it returns at all', () => {
    fc.assert(
      fc.property(baseDirArb, fc.array(segmentArb, { maxLength: 4 }), (baseDir, segments) => {
        let result: string;
        try {
          result = safePath(baseDir, ...segments);
        } catch {
          return true;
        }
        // Callers pass the result straight to fs calls, so a relative or
        // unnormalised return value would resolve against process.cwd() at the
        // syscall instead of against the base that was just validated.
        expect(path.isAbsolute(result)).toBe(true);
        expect(result).toBe(path.normalize(result));
        return true;
      }),
      { numRuns: 1000 },
    );
  });

  it('accepts any single path component that contains no separator or dot-dot', () => {
    // The complement of the property above: a guard that rejected everything
    // would satisfy "never returns an escaping path" vacuously. This pins the
    // ALLOW side, so over-tightening the boundary fails here.
    fc.assert(
      fc.property(
        baseDirArb,
        fc.string({ minLength: 1 }).filter(
          (s) => !s.includes('/') && !s.includes('\0') && s !== '.' && s !== '..',
        ),
        (baseDir, name) => {
          expect(safePath(baseDir, name)).toBe(path.resolve(baseDir, name));
          return true;
        },
      ),
      { numRuns: 1000 },
    );
  });

  it('rejects a sibling directory that shares the base name as a string prefix', () => {
    // The shrunk counterexample from the first run of this suite, kept as a
    // regression: `/app-evil` is not under `/app`, but it does start with it.
    fc.assert(
      fc.property(
        fc.constantFrom('/app', '/data/scan', '/tmp/clone'),
        fc.constantFrom('-evil', '-backup', 'x', '2'),
        fc.constantFrom('secret.md', 'a/b.txt', 'id_rsa'),
        (baseDir, suffix, tail) => {
          // Absolute form: `/app-evil/secret.md` is not under `/app`, but it
          // does start with the string `/app`.
          expect(() => safePath(baseDir, `${baseDir}${suffix}/${tail}`)).toThrow(
            /Path traversal detected/,
          );
          // Relative form reaching the same place: `../app-evil/secret.md`.
          expect(
            () => safePath(baseDir, `../${path.basename(baseDir)}${suffix}/${tail}`),
          ).toThrow(/Path traversal detected/);
          return true;
        },
      ),
      { numRuns: 200 },
    );
  });
});
