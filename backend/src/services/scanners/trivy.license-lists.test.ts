/**
 * The shipped trivy license lists carry trivy's own lists plus this product's additions.
 *
 * Until 0.2.3 `scanner-configs/trivy.yaml` set forbidden and restricted to the additions only.
 * A list in a trivy config replaces trivy's own, so every license trivy itself classes forbidden
 * or restricted that the additions did not name was reported in category `unknown`, severity
 * info. Measured with trivy 0.76.2 in the scanner image, one package per license:
 *
 *   license              0.2.2 config        0.2.3 config
 *   WTFPL                unknown             forbidden  CRITICAL
 *   CC-BY-NC-4.0         unknown             forbidden  CRITICAL
 *   OSL-3.0              unknown             restricted HIGH
 *   Sleepycat            unknown             restricted HIGH
 *   LGPL-2.1-only        unknown             reciprocal MEDIUM
 *   LGPL-3.0-or-later    unknown             reciprocal MEDIUM
 *   AGPL-3.0-only        forbidden CRITICAL  forbidden  CRITICAL
 *   GPL-3.0-only         restricted HIGH     restricted HIGH
 *   SSPL-1.0             restricted HIGH     restricted HIGH
 *   MPL-2.0              reciprocal MEDIUM   reciprocal MEDIUM
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';
import { TRIVY_OWN_LICENSE_LISTS, licensesLeftUnclassified } from './trivy-license-lists.js';

const SHIPPED_TEXT = readFileSync(path.resolve(__dirname, '../../../../scanner-configs/trivy.yaml'), 'utf8');
const SHIPPED = (loadYaml(SHIPPED_TEXT) as { license: Record<string, string[]> }).license;

describe('scanner-configs/trivy.yaml license lists', () => {
  it('leaves none of trivy\'s own forbidden or restricted licenses unclassified', () => {
    expect(licensesLeftUnclassified(SHIPPED_TEXT)).toEqual([]);
  });

  it('keeps every one of trivy\'s own forbidden licenses forbidden', () => {
    for (const l of TRIVY_OWN_LICENSE_LISTS.forbidden) expect(SHIPPED.forbidden).toContain(l);
  });

  it('keeps every one of trivy\'s own restricted licenses restricted, except LGPL', () => {
    for (const l of TRIVY_OWN_LICENSE_LISTS.restricted.filter((x) => !x.startsWith('LGPL-'))) expect(SHIPPED.restricted).toContain(l);
  });

  it('keeps every one of trivy\'s own reciprocal licenses reciprocal (a reciprocal list replaces trivy\'s too)', () => {
    for (const l of TRIVY_OWN_LICENSE_LISTS.reciprocal) expect(SHIPPED.reciprocal).toContain(l);
  });

  it('reports LGPL as reciprocal (weak copyleft), never restricted', () => {
    for (const v of ['2.0', '2.1', '3.0']) {
      for (const id of [`LGPL-${v}`, `LGPL-${v}-only`, `LGPL-${v}-or-later`]) {
        expect(SHIPPED.reciprocal).toContain(id);
        expect(SHIPPED.restricted).not.toContain(id);
      }
    }
  });

  it('keeps this product\'s additions', () => {
    for (const l of ['AGPL-1.0-only', 'AGPL-1.0-or-later', 'AGPL-3.0-only', 'AGPL-3.0-or-later']) expect(SHIPPED.forbidden).toContain(l);
    for (const l of ['GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later', 'SSPL-1.0', 'BSL-1.1', 'EUPL-1.1', 'EUPL-1.2']) {
      expect(SHIPPED.restricted).toContain(l);
    }
  });

  it('puts no license in two categories', () => {
    const seen = new Map<string, string>();
    for (const c of ['forbidden', 'restricted', 'reciprocal', 'ignored']) {
      for (const l of SHIPPED[c] ?? []) {
        expect(seen.get(l), `${l} in ${c} and ${seen.get(l)}`).toBeUndefined();
        seen.set(l, c);
      }
    }
  });
});

describe('licensesLeftUnclassified', () => {
  it('names what a config of additions only drops (the 0.2.2 shape)', () => {
    const left = licensesLeftUnclassified('license:\n  forbidden:\n    - AGPL-3.0-only\n  restricted:\n    - GPL-3.0-only\n');
    expect(left).toEqual(expect.arrayContaining(['WTFPL', 'CC-BY-NC-4.0', 'LGPL-2.1', 'OSL-3.0', 'Sleepycat']));
    expect(left).not.toContain('MPL-2.0');
  });

  it('is empty when the config sets no list (trivy\'s own lists apply) or cannot be read', () => {
    expect(licensesLeftUnclassified('license:\n  full: true\n')).toEqual([]);
    expect(licensesLeftUnclassified('vulnerability: {}\n')).toEqual([]);
    expect(licensesLeftUnclassified(':\n  - [unclosed')).toEqual([]);
  });

  it('counts a license moved to another category as classified', () => {
    const own = TRIVY_OWN_LICENSE_LISTS;
    const yaml = [
      'license:',
      '  forbidden:', ...own.forbidden.map((l) => `    - ${l}`),
      '  restricted:', ...own.restricted.filter((l) => l !== 'LGPL-2.1').map((l) => `    - ${l}`),
      '  reciprocal:', '    - LGPL-2.1',
    ].join('\n');
    expect(licensesLeftUnclassified(yaml)).toEqual([]);
  });
});
