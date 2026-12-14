/**
 * scanner-configs/trivy.yaml says only what trivy does with it.
 *
 * Measured 2026-11-15 with trivy 0.76.0 in the scanner image: the key names trivy reads are the ones
 * `trivy fs --generate-default-config` writes. The 0.2.1 file carried keys trivy never read:
 * top-level `skip-dirs`/`skip-files` (a fake token in build/, vendor/, dist/, *.spec.js was reported
 * with and without the file), top-level `scanners` and `pkg-types`, `vulnerability.type`, and
 * `license.confidence-level` (`confidencelevel: 0.99` dropped a license matched at 0.969;
 * `confidence-level: 0.99` did not). It also carried keys the adapter's arguments override
 * (`severity`, `format`, `list-all-pkgs`, `db.*`). The file without them gave byte-identical
 * results (vuln, misconfig, secret and license) on a fixture of lockfiles, licenses, Dockerfiles and
 * fake tokens.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { load } from 'js-yaml';

const text = readFileSync(fileURLToPath(new URL('../../../../scanner-configs/trivy.yaml', import.meta.url)), 'utf8');

function leafKeys(v: unknown, prefix = ''): string[] {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return [prefix];
  return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => leafKeys(x, prefix ? `${prefix}.${k}` : k));
}

describe('shipped scanner-configs/trivy.yaml', () => {
  it('holds only keys trivy 0.76.0 reads and the adapter does not override', () => {
    expect(leafKeys(load(text)).sort()).toEqual([
      'cache.backend',
      'exit-code',
      'license.forbidden',
      'license.full',
      'license.ignored',
      // Read by trivy (pkg/flag/license_flags.go, ConfigName "license.reciprocal"); measured 2026-12-14
      // with trivy 0.76.2: LGPL-2.1-only listed here is reported in category reciprocal.
      'license.reciprocal',
      'license.restricted',
      'misconfiguration.include-non-failures',
      'timeout',
      'vulnerability.ignore-unfixed',
    ]);
  });

  it('names no exclusion that is not in force', () => {
    const doc = load(text) as Record<string, unknown>;
    for (const dead of ['skip-dirs', 'skip-files', 'scanners', 'pkg-types', 'severity', 'format', 'list-all-pkgs', 'db']) expect(doc, dead).not.toHaveProperty(dead);
    expect((doc.license as Record<string, unknown>)).not.toHaveProperty('confidence-level');
    expect((doc.vulnerability as Record<string, unknown>)).not.toHaveProperty('type');
  });
});
