/**
 * Scanners whose tool ships ONLY in the opt-in `scanner-extended` image.
 *
 * ── Why this exists (0.2.0 image split) ──────────────────────────────────────
 * The default scanner image (`Dockerfile.scanner`, target `scanner`) must pass the
 * release rule: no HIGH/CRITICAL finding that has a fix, and none in a language
 * package. A set of tools carries advisories with no compatible fix today, so they
 * moved to the opt-in `scanner-extended` image (target `scanner-extended`), whose
 * remaining findings are disclosed in docs/SECURITY-ACCEPTED-RISK.md.
 *
 * Every one of those scanners invokes its tool as
 * `<tool> ... 2>/dev/null || true` (or through `runTool`), so on an image WITHOUT
 * the tool the shell swallows "command not found", the scanner parses empty
 * output, and reports `success: true` with zero findings: a CLEAN result for a
 * scan that never ran. That is the exact defect class REQ-SB-078 removed, and it
 * would come back silently for every scanner below the moment the default image
 * stopped shipping its tool.
 *
 * So each of these scanners calls {@link extendedImageGate} AFTER its own
 * applicability checks (no target URL, no CI config, no manifest, ...) and BEFORE
 * it first executes the tool. When the tool is not on PATH the scanner returns a
 * LOUD skip: `skipReason: 'tool_not_installed'` (a coverage GAP in
 * quality-score.ts, never not-applicable) with a `skipHint` naming the
 * scanner-extended image. The applicability checks stay first on purpose: a
 * scanner that would not have applied anyway (pa11y with no target URL) keeps
 * its not-applicable reason instead of being priced as a gap.
 *
 * The probe is the truth, not a flag: the gate looks for the executable on PATH in
 * the container the scan runs in, so the same code behaves correctly on either
 * image and on a hand-built one.
 *
 * `pytest`, `mutmut` and `hypothesis` are default-image tools with an extended-only DEPENDENCY: pip,
 * which they use to install the scan target's Python requirements (python-env.ts). The default image
 * removes pip (every pip release vendors urllib3/msgpack/setuptools versions
 * with HIGH advisories). They gate on pip only on the code path that needs it
 * -- see pytest.ts, mutmut.ts and hypothesis.ts. libyear's Python leg used pip as well; it now reads the
 * project's pinned versions and asks pypi.org for release dates
 * (python-freshness.ts), so it needs neither pip nor this image.
 */
import { accessSync, constants, statSync } from 'fs';
import { delimiter, join } from 'path';
import type { ScannerResult } from '../../types/index.js';

/** The image that carries the tools below. */
export const EXTENDED_IMAGE = 'scanner-extended';

/** How to get it, quoted in every skip hint. */
export const EXTENDED_IMAGE_HOWTO =
  'docker compose -f docker-compose.yml -f docker-compose.scanner-extended.yml up -d --build scanner';

export interface ExtendedRequirement {
  /** Executables the scanner needs. ALL must be on PATH. */
  readonly bins: readonly string[];
  /** Plain-language name of what is missing, for the hint. */
  readonly what: string;
}

/**
 * Scanner name (as in SCANNER_MAP) -> what it needs from the extended image.
 * Must stay in step with Dockerfile.scanner: the default `scanner` stage asserts
 * every bin below is ABSENT, and `extended-image.test.ts` pins that.
 */
export const EXTENDED_IMAGE_REQUIREMENTS = {
  grype: { bins: ['grype'], what: 'grype' },
  dockle: { bins: ['dockle'], what: 'dockle' },
  poutine: { bins: ['poutine'], what: 'poutine' },
  newman: { bins: ['newman'], what: 'newman' },
  cdxgen: { bins: ['cdxgen'], what: 'cdxgen' },
  backstop: { bins: ['backstop'], what: 'BackstopJS' },
  pa11y: { bins: ['pa11y', 'pa11y-ci'], what: 'pa11y / pa11y-ci' },
  checkov: { bins: ['checkov'], what: 'checkov' },
  'license-finder': { bins: ['license_finder'], what: 'LicenseFinder' },
  pytest: { bins: ['pip3'], what: "pip (needed to install the scan target's Python dependencies)" },
  mutmut: { bins: ['pip3'], what: "pip (needed to install the scan target's Python dependencies for its tests)" },
  hypothesis: { bins: ['pip3'], what: "pip (needed to install the scan target's Python dependencies for its property tests)" },
} as const satisfies Record<string, ExtendedRequirement>;

export type ExtendedImageScanner = keyof typeof EXTENDED_IMAGE_REQUIREMENTS;

/**
 * True when `bin` is an executable regular file in one of the PATH directories.
 * `bin` is always a constant from the table above, never user input.
 */
export function isOnPath(bin: string, pathEnv: string = process.env.PATH ?? ''): boolean {
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, bin);
    try {
      accessSync(candidate, constants.X_OK);
      if (statSync(candidate).isFile()) return true;
    } catch {
      // not here; keep looking
    }
  }
  return false;
}

/** The executables `scanner` needs that are not on PATH (empty = all present). */
export function missingExtendedTools(scanner: ExtendedImageScanner): string[] {
  return EXTENDED_IMAGE_REQUIREMENTS[scanner].bins.filter((b) => !isOnPath(b));
}

/**
 * The LOUD skip. `skipped: true` + `tool_not_installed` is a coverage gap
 * (GAP_REASONS in quality-score.ts), so the scan record says this scanner did
 * not run, and why, instead of showing a clean result.
 */
export function extendedImageSkip(
  scanner: ExtendedImageScanner,
  missing: readonly string[],
  startTime: number,
): ScannerResult {
  const { what } = EXTENDED_IMAGE_REQUIREMENTS[scanner];
  return {
    scanner,
    success: true,
    skipped: true,
    skipReason: 'tool_not_installed',
    skipHint:
      `Requires the ${EXTENDED_IMAGE} image: ${what} (${missing.join(', ')}) is not installed in this scanner image. ` +
      `The default image leaves it out because it carries HIGH/CRITICAL advisories with no compatible fix today. ` +
      `Opt in with \`${EXTENDED_IMAGE_HOWTO}\`; its remaining findings are listed in docs/SECURITY-ACCEPTED-RISK.md.`,
    findings: [],
    duration: Date.now() - startTime,
    rawOutput: `${scanner} NOT RUN: ${missing.join(', ')} not installed in this scanner image (requires the ${EXTENDED_IMAGE} image)`,
  };
}

/**
 * Call after the scanner's own applicability checks and before its first tool
 * exec. Returns the loud skip when a required executable is missing, else `null`
 * (run the tool).
 */
export function extendedImageGate(scanner: ExtendedImageScanner, startTime: number): ScannerResult | null {
  const missing = missingExtendedTools(scanner);
  return missing.length > 0 ? extendedImageSkip(scanner, missing, startTime) : null;
}
