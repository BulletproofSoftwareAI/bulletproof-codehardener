/**
 * The shipped scanner-configs/gitleaks.toml keeps gitleaks' built-in rules.
 *
 * The defect: the file's `[extend]` block said "all built-in rules remain
 * active" but had no `useDefault = true`. gitleaks then runs ONLY the rules the
 * file defines (49), while the adapter's evidence said "150+ secret patterns".
 *
 * Measured 2026-11-15 with gitleaks 8.30.1 in the scanner image, `gitleaks
 * detect --no-git` on a fixture of randomly generated fake tokens:
 *
 *   no config                       github-pat, private-key, pypi-upload-token, shopify-access-token
 *   shipped config, as it was       github-pat, saml-private-key      (the two built-in-only rules: nothing)
 *   shipped config with useDefault  github-pat, private-key, saml-private-key, pypi-upload-token, shopify-access-token
 *
 * This test pins the config line; it does not replace that measurement.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

describe('shipped scanner-configs/gitleaks.toml', () => {
  it('extends gitleaks\' built-in rules (useDefault = true in [extend]), so its own rules are added to them, not run instead of them', () => {
    const file = fileURLToPath(new URL('../../../../scanner-configs/gitleaks.toml', import.meta.url));
    const active = readFileSync(file, 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    const start = active.indexOf('[extend]');
    expect(start, 'the file has an [extend] table').toBeGreaterThanOrEqual(0);
    const end = active.findIndex((l, i) => i > start && l.startsWith('['));
    const table = active.slice(start + 1, end < 0 ? undefined : end);
    expect(table.filter((l) => /^useDefault\s*=/.test(l))).toEqual(['useDefault = true']);
  });
});
