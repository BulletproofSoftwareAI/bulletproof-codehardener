/**
 * PHPStan is installed in both scanner images (Dockerfile.scanner step 53) and its
 * absence fails the build.
 *
 * Until 0.2.3 the step asked Alpine for php82 (Alpine 3.23 carries php83, php84 and
 * php85 only), sent the error to /dev/null, linked a binary under /root that the
 * `scanner` user cannot read, and fell back to `echo "PHPStan unavailable"`. No image
 * ever had PHPStan, and every scan of a PHP project reported it as errored. These
 * tests read the Dockerfile the image is built from; the build's own self-test
 * (`phpstan --version`, no fallback) is what proves the binary runs.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const DOCKERFILE = readFileSync(path.resolve(__dirname, '../../../Dockerfile.scanner'), 'utf8');

/** The RUN instruction of step 53, from its comment to the next numbered step. */
function phpstanStep(): string {
  const start = DOCKERFILE.indexOf('# 53. PHPStan');
  const end = DOCKERFILE.indexOf('# 54. ', start);
  expect(start).toBeGreaterThanOrEqual(0);
  expect(end).toBeGreaterThan(start);
  return DOCKERFILE.slice(start, end).split('\n').filter((l) => !l.trimStart().startsWith('#')).join('\n');
}

describe('Dockerfile.scanner: PHPStan', () => {
  it('installs a PHP that the base image\'s Alpine release carries', () => {
    const step = phpstanStep();
    expect(step).toMatch(/apk add --no-cache php8[345] /);
    expect(step).not.toMatch(/php82/);
  });

  it('downloads one pinned PHPStan release and checks its SHA-256 before installing it', () => {
    const step = phpstanStep();
    expect(step).toMatch(/phpstan\/releases\/download\/\d+\.\d+\.\d+\/phpstan\.phar/);
    expect(step).toMatch(/[0-9a-f]{64} {2}\/tmp\/phpstan\.phar" \| sha256sum -c -/);
    expect(step.indexOf('sha256sum -c')).toBeLessThan(step.indexOf('install -m 0755'));
    expect(step).not.toMatch(/composer global require/);
  });

  it('puts the binary where the scanner user can run it, not under /root', () => {
    const step = phpstanStep();
    expect(step).toMatch(/install -m 0755 \/tmp\/phpstan\.phar \/usr\/local\/bin\/phpstan/);
    expect(step).not.toMatch(/\/root\//);
  });

  it('has no best-effort fallback: a failed install fails the build', () => {
    const step = phpstanStep();
    expect(step).not.toMatch(/\|\|/);
    expect(step).not.toMatch(/2>\/dev\/null/);
    expect(step).toMatch(/&& phpstan --version\s*$/);
  });

  it('is a required tool in the shared self-test, not an EXCEPTION', () => {
    const line = DOCKERFILE.split('\n').find((l) => l.includes('echo "35. PHPStan'));
    expect(line).toBeDefined();
    expect(line).not.toMatch(/EXCEPTION|optional|\|\|/);
    expect(line).toMatch(/&& phpstan --version && \\$/);
  });
});
