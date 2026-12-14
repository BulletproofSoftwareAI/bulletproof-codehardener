/**
 * trivy's own license categories, and which of its forbidden and restricted licenses a
 * trivy config would leave unclassified.
 *
 * A `license.forbidden`, `license.restricted` or `license.reciprocal` list in a trivy config
 * REPLACES trivy's own list for that category; it does not add to it. A license trivy itself
 * classes forbidden or restricted that no list in effect names is then reported in category
 * `unknown`, severity info (measured with trivy 0.76.2: WTFPL, CC-BY-NC-4.0, OSL-3.0,
 * Sleepycat, LGPL-2.1-only, LGPL-3.0-or-later). The shipped `scanner-configs/trivy.yaml`
 * carries trivy's lists plus this product's additions, so it leaves none.
 *
 * Source: trivy v0.76.2, pkg/licensing/expression/category.go (ForbiddenLicenses,
 * RestrictedLicenses, ReciprocalLicenses). Re-take these when the scanner image moves to
 * another trivy release (backend/scanner-go-tools/tools.txt).
 */
import { load as loadYaml } from 'js-yaml';

export const TRIVY_LICENSE_LISTS_VERSION = '0.76.2';

export const TRIVY_OWN_LICENSE_LISTS = {
  forbidden: [
    'AGPL-1.0', 'AGPL-3.0',
    'CC-BY-NC-1.0', 'CC-BY-NC-2.0', 'CC-BY-NC-2.5', 'CC-BY-NC-3.0', 'CC-BY-NC-4.0',
    'CC-BY-NC-ND-1.0', 'CC-BY-NC-ND-2.0', 'CC-BY-NC-ND-2.5', 'CC-BY-NC-ND-3.0', 'CC-BY-NC-ND-4.0',
    'CC-BY-NC-SA-1.0', 'CC-BY-NC-SA-2.0', 'CC-BY-NC-SA-2.5', 'CC-BY-NC-SA-3.0', 'CC-BY-NC-SA-4.0',
    'Commons-Clause', 'Facebook-2-Clause', 'Facebook-3-Clause', 'Facebook-Examples', 'WTFPL',
  ],
  restricted: [
    'BCL',
    'CC-BY-ND-1.0', 'CC-BY-ND-2.0', 'CC-BY-ND-2.5', 'CC-BY-ND-3.0', 'CC-BY-ND-4.0',
    'CC-BY-SA-1.0', 'CC-BY-SA-2.0', 'CC-BY-SA-2.5', 'CC-BY-SA-3.0', 'CC-BY-SA-4.0',
    'GPL-1.0', 'GPL-2.0', 'GPL-2.0-with-autoconf-exception', 'GPL-2.0-with-bison-exception',
    'GPL-2.0-with-classpath-exception', 'GPL-2.0-with-font-exception', 'GPL-2.0-with-GCC-exception',
    'GPL-3.0', 'GPL-3.0-with-autoconf-exception', 'GPL-3.0-with-GCC-exception',
    'LGPL-2.0', 'LGPL-2.1', 'LGPL-3.0',
    'NPL-1.0', 'NPL-1.1', 'OSL-1.0', 'OSL-1.1', 'OSL-2.0', 'OSL-2.1', 'OSL-3.0', 'QPL-1.0', 'Sleepycat',
  ],
  reciprocal: [
    'APSL-1.0', 'APSL-1.1', 'APSL-1.2', 'APSL-2.0', 'CDDL-1.0', 'CDDL-1.1', 'CPL-1.0',
    'EPL-1.0', 'EPL-2.0', 'FreeImage', 'IPL-1.0', 'MPL-1.0', 'MPL-1.1', 'MPL-2.0', 'Ruby',
  ],
} as const;

type Category = keyof typeof TRIVY_OWN_LICENSE_LISTS;
const CATEGORIES: Category[] = ['forbidden', 'restricted', 'reciprocal'];

/**
 * trivy's own forbidden and restricted licenses that the lists in effect under this config
 * (the config's list where it sets one, trivy's own where it does not) name in none of
 * forbidden, restricted or reciprocal. Empty when the config sets no list, or cannot be read.
 */
export function licensesLeftUnclassified(yamlText: string): string[] {
  let lic: Record<string, unknown> | undefined;
  try {
    lic = (loadYaml(yamlText) as { license?: Record<string, unknown> } | null)?.license;
  } catch {
    return [];
  }
  if (!lic) return [];
  const named = new Set<string>();
  for (const c of CATEGORIES) {
    const set = lic[c];
    const inEffect = Array.isArray(set) ? set.filter((x): x is string => typeof x === 'string') : TRIVY_OWN_LICENSE_LISTS[c];
    for (const l of inEffect) named.add(l);
  }
  return [...TRIVY_OWN_LICENSE_LISTS.forbidden, ...TRIVY_OWN_LICENSE_LISTS.restricted].filter((l) => !named.has(l));
}
