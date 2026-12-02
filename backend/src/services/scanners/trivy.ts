import { existsSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'fs';
import { readRegularFileSync } from '../../utils/read-regular-file.js';
import { tmpdir } from 'os';
import { join } from 'path';
import { load as loadYaml } from 'js-yaml';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_HEAVY_MS } from './exec-timeouts.js';
import { execArgvTolerant, rejectedInputResult, validateImageRef } from './argv-exec.js';
import { BAKED, dockerCliVars } from './tool-env.js';
import { enumerateScanTargetFiles, type ScanTargetFileList } from './scan-target-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted, withDefaultExclusion, type DefaultExclusion } from './left-out.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-trivy');

/**
 * trivy's vulnerability DB is the read-only copy baked into the image, linked
 * into the run's own home where trivy looks for it ($XDG_CACHE_HOME/trivy/db).
 * `--skip-db-update`: a scan never rewrites it (and could not: it is
 * root-owned), so nothing a scanned repository runs can change the DB a later
 * scan reads. It is as fresh as the image; the evidence says when it was built.
 */
export const TRIVY_HOME_LINKS: Record<string, string> = { '.cache/trivy/db': BAKED.trivyDb };

/** The baked DB's `UpdatedAt` (its metadata.json), or null when it cannot be read. */
export function trivyDbUpdatedAt(): string | null {
  try {
    const meta = JSON.parse(readFileSync(`${BAKED.trivyDb}/metadata.json`, 'utf8')) as { UpdatedAt?: unknown };
    return typeof meta.UpdatedAt === 'string' ? meta.UpdatedAt : null;
  } catch {
    return null;
  }
}

export interface TrivyResult {
  Results?: Array<{
    Target: string;
    Type: string;
    Class?: string;
    /** With `--list-all-pkgs`: every package trivy found in the target; `Dev` marks a development dependency. */
    Packages?: Array<{ ID?: string; Name: string; Dev?: boolean; Licenses?: string[]; Identifier?: { UID?: string } }>;
    Vulnerabilities?: Array<{
      VulnerabilityID: string;
      PkgID?: string;
      PkgName: string;
      InstalledVersion: string;
      FixedVersion?: string;
      Severity: string;
      Title: string;
      Description: string;
      PrimaryURL?: string;
      CVSS?: Record<string, { V3Score?: number }>;
      /**
       * Package URL, e.g. `pkg:npm/postcss@8.4.31`. Carries NO workspace
       * qualifier and trivy leaves `PkgPath` null for lockfile findings, so the
       * purl alone cannot distinguish the same package in two of this repo's six
       * lockfiles. Cross-scanner dedup therefore keys on the normalized file
       * path as well — see cross-scanner-dedup.ts.
       *
       * DELIBERATELY declared on `Vulnerabilities` ONLY, never on `Licenses`.
       * License findings must stay purl-less: the dedup key requires a purl, and
       * that absence is the only thing keeping this scan's 406 `LICENSE-MIT`
       * rows from collapsing into one.
       */
      PkgIdentifier?: { PURL?: string; UID?: string };
    }>;
    /**
     * `CauseMetadata.Code.Lines` is NOT declared and never read: it carries the
     * lines of the file around the cause as they are in the file (`Content` and the
     * ANSI-coloured `Highlighted`), and trivy masks nothing there. Measured
     * 2026-11-15, trivy 0.76.0 in the scanner image: a fake token in a Dockerfile
     * `ENV`/`ARG` (DS-0031) and a fake password in a Kubernetes `env` value and a
     * terraform `password` argument (every KSV-/AWS- rule on that resource) came
     * back unmasked in the `Code.Lines` of each of those misconfigurations, and in
     * no other field (`Message` names the variable, not its value).
     */
    Misconfigurations?: Array<{
      ID: string;
      Title: string;
      Description: string;
      Severity: string;
      Resolution?: string;
    }>;
    Licenses?: Array<{
      Severity: string;
      Category: string;
      PkgName: string;
      FilePath: string;
      Name: string;
      Confidence: number;
      Link: string;
    }>;
    /**
     * Secret findings (trivy 0.76, measured on a fixture with a planted token).
     * `Match` is the matching line with the secret itself replaced by `*`.
     * `Code.Lines` is NOT declared and never read: it carries the lines around
     * the match as they are in the file, and a second secret on the next line
     * arrives there unmasked.
     */
    Secrets?: Array<{
      RuleID: string;
      Category?: string;
      Severity: string;
      Title?: string;
      StartLine?: number;
      EndLine?: number;
      Match?: string;
    }>;
  }>;
}

function mapSeverity(trivySeverity: string): Severity {
  const map: Record<string, Severity> = {
    CRITICAL: 'critical',
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
    UNKNOWN: 'info',
  };
  return map[trivySeverity.toUpperCase()] || 'info';
}

/**
 * The development dependencies trivy listed, per target file: package ids (`ID`, `Identifier.UID`) and
 * the names that occur ONLY as development dependencies there.
 */
function devPackagesOf(result: TrivyResult): Map<string, { ids: Set<string>; names: Set<string> }> {
  const out = new Map<string, { ids: Set<string>; names: Set<string> }>();
  for (const target of result.Results ?? []) {
    const pkgs = target.Packages ?? [];
    const dev = pkgs.filter((p) => p.Dev === true);
    if (!dev.length) continue;
    const prodNames = new Set(pkgs.filter((p) => p.Dev !== true).map((p) => p.Name));
    const entry = out.get(target.Target) ?? { ids: new Set<string>(), names: new Set<string>() };
    for (const p of dev) {
      if (p.ID) entry.ids.add(p.ID);
      if (p.Identifier?.UID) entry.ids.add(p.Identifier.UID);
      if (!prodNames.has(p.Name)) entry.names.add(p.Name);
    }
    out.set(target.Target, entry);
  }
  return out;
}

/**
 * Development dependencies (trivy's `pkg.include-dev-deps`, false by default). trivy leaves them out of
 * the report unless asked; the filesystem scan asks (`--include-dev-deps`) and marks what they bring.
 * Measured 2026-11-15, trivy 0.76.0 in the scanner image, a package-lock.json with minimist 1.2.0 and
 * lodash 4.17.15 as a devDependency: without the flag 2 vulnerabilities (minimist) and lodash missing from
 * the package list; with it 8, lodash listed with `"Dev": true`.
 */
export const TRIVY_DEV_DEPENDENCY: DefaultExclusion = {
  rule: 'trivy.dev-dependencies',
  why: 'a development dependency is not shipped with the application, so its vulnerabilities and licenses do not reach users',
  source: 'trivy\'s own default: `pkg.include-dev-deps: false` (the scan asks with --include-dev-deps and marks what they bring)',
};

function parseTrivyResults(result: TrivyResult, source: 'filesystem' | 'image', markDev = false): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  if (!result.Results) return findings;
  const devByTarget = markDev ? devPackagesOf(result) : new Map<string, { ids: Set<string>; names: Set<string> }>();
  const push = (finding: NormalizedFinding, dev: boolean) => findings.push(dev ? withDefaultExclusion(finding, TRIVY_DEV_DEPENDENCY) : finding);

  for (const target of result.Results) {
    const dev = devByTarget.get(target.Target);
    // Process vulnerabilities
    if (target.Vulnerabilities) {
      for (const vuln of target.Vulnerabilities) {
        const isDev = !!dev && ((!!vuln.PkgID && dev.ids.has(vuln.PkgID)) || (!!vuln.PkgIdentifier?.UID && dev.ids.has(vuln.PkgIdentifier.UID)));
        push({
          ruleId: vuln.VulnerabilityID,
          severity: mapSeverity(vuln.Severity),
          title: `${vuln.VulnerabilityID}: ${vuln.Title || vuln.PkgName}`,
          description: vuln.Description || `Vulnerability in ${vuln.PkgName}`,
          filePath: target.Target,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: `Package: ${vuln.PkgName}\nInstalled: ${vuln.InstalledVersion}\nFixed: ${vuln.FixedVersion || 'N/A'}`,
          cweId: null,
          owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
          fixAvailable: !!vuln.FixedVersion,
          fixDescription: vuln.FixedVersion
            ? `Update ${vuln.PkgName} to version ${vuln.FixedVersion}`
            : null,
          metadata: {
            primaryUrl: vuln.PrimaryURL,
            cvss: vuln.CVSS,
            packageType: target.Type,
            scanSource: source,
            // Only set when trivy actually supplied one. An empty string here
            // would be a purl for dedup purposes and would group unrelated rows.
            ...(vuln.PkgIdentifier?.PURL ? { purl: vuln.PkgIdentifier.PURL } : {}),
          },
        }, isDev);
      }
    }

    // Process misconfigurations
    if (target.Misconfigurations) {
      for (const misconfig of target.Misconfigurations) {
        findings.push({
          ruleId: misconfig.ID,
          severity: mapSeverity(misconfig.Severity),
          title: misconfig.Title,
          description: misconfig.Description,
          filePath: target.Target,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A05:2021-Security Misconfiguration',
          fixAvailable: !!misconfig.Resolution,
          fixDescription: misconfig.Resolution || null,
          metadata: { scanSource: source },
        });
      }
    }

    // Process secret findings. Until 0.2.2 these were requested (`--scanners
    // ...,secret`), listed in the evidence as "Secret detection", and then
    // dropped here: the parser had no branch for `Secrets`.
    if (target.Secrets) {
      for (const secret of target.Secrets) {
        const what = secret.Title || secret.RuleID;
        const line = typeof secret.StartLine === 'number' && secret.StartLine > 0 ? secret.StartLine : null;
        findings.push({
          ruleId: secret.RuleID,
          severity: mapSeverity(secret.Severity),
          title: `Secret Detected: ${what}`,
          description: `A potential secret was found in ${source === 'image' ? 'the container image' : 'your codebase'}. Type: ${what}. This could lead to credential exposure and unauthorized access.`,
          filePath: target.Target,
          lineNumber: line,
          columnNumber: null,
          // trivy's own masked line only; see the note on `Secrets` above.
          codeSnippet: secret.Match ? `${line ? `Line ${line}: ` : ''}${secret.Match}` : null,
          cweId: 'CWE-798',
          owaspCategory: 'A07:2021-Identification and Authentication Failures',
          fixAvailable: true,
          fixDescription: 'Remove the hardcoded secret and use environment variables or a secret management system instead. Rotate the exposed credential immediately.',
          metadata: {
            scanSource: source,
            ...(secret.Category ? { secretCategory: secret.Category } : {}),
            ...(typeof secret.EndLine === 'number' ? { endLine: secret.EndLine } : {}),
          },
        });
      }
    }

    // Process license findings
    if (target.Licenses) {
      for (const license of target.Licenses) {
        const licenseSeverity = mapSeverity(license.Severity);
        push({
          ruleId: `LICENSE-${license.Name}`,
          severity: licenseSeverity,
          title: `License Compliance: ${license.Name} in ${license.PkgName}`,
          description: `Package ${license.PkgName} uses license ${license.Name} (category: ${license.Category}). Review for compliance with your organization's license policy.`,
          filePath: license.FilePath || target.Target,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: `Package: ${license.PkgName}\nLicense: ${license.Name}\nCategory: ${license.Category}`,
          cweId: null,
          owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
          fixAvailable: false,
          fixDescription: null,
          metadata: {
            licenseCategory: license.Category,
            confidence: license.Confidence,
            link: license.Link,
            scanSource: source,
          },
        }, !!dev && dev.names.has(license.PkgName));
      }
    }
  }

  return findings;
}

/**
 * The report text kept as `rawOutput` (returned by the n8n hook and uploaded to
 * DefectDojo). A report that carries source lines of the target is
 * re-serialized without them: each secret finding's `Code` (the file's lines
 * around the match, unmasked except for the match itself) and each
 * misconfiguration's `CauseMetadata.Code` (the file's lines around the cause,
 * nothing masked; see the note on `Misconfigurations`). The finding's `Match`
 * (trivy's masked line) and the misconfiguration's `StartLine`/`EndLine` stay.
 * A report with neither is kept byte for byte.
 */
export function trivyReportForStorage(raw: string, parsed: TrivyResult): string {
  let stripped = false;
  for (const target of parsed.Results ?? []) {
    for (const secret of target.Secrets ?? []) {
      if ('Code' in secret) {
        delete (secret as { Code?: unknown }).Code;
        stripped = true;
      }
    }
    for (const misconfig of target.Misconfigurations ?? []) {
      const cause = (misconfig as { CauseMetadata?: Record<string, unknown> }).CauseMetadata;
      if (cause && typeof cause === 'object' && 'Code' in cause) {
        delete cause.Code;
        stripped = true;
      }
    }
  }
  return stripped ? JSON.stringify(parsed) : raw;
}

/**
 * trivy's own switches that keep it from contacting hosts by itself (each in
 * `trivy fs --help` of the image's trivy 0.76):
 *  - `--offline-scan`: no API request to identify dependencies. Without it a
 *    repository's pom.xml `<repositories>` (and Maven Central) were contacted
 *    for parent and dependency POMs: a host the repository chose.
 *  - `--skip-check-update`: the embedded misconfiguration checks, not a bundle
 *    downloaded from mirror.gcr.io.
 *  - `--skip-version-check`, `--disable-telemetry`: no request to check.trivy.dev.
 * NOT stopped by any trivy flag: terraform `module` blocks with a remote
 * `source` (git::, https://, a registry) are still fetched by trivy's
 * misconfiguration scanner, from the host the repository names (README).
 */
export const TRIVY_OFFLINE_FLAGS = '--offline-scan --skip-check-update --skip-version-check --disable-telemetry';

/**
 * trivy's built-in secret allow rules: a secret in a path one of them matches is not reported. Each can
 * be switched off by id (`disable-allow-rules` in a secret config), which is how the scan reports what
 * they set aside. Measured 2026-11-15, trivy 0.76.0 in the scanner image, one fake GitHub token in each
 * of 80 probe paths: 36 reported; with each id switched off alone, exactly the paths below became
 * reported (the patterns here reproduce that split; e.g. `src/attestation.py`, `src/mytest.py`,
 * `Example/a.py`, `b.MD`, `vendor/x.go` and `locale/y.py` stay reported with every rule on); with all of
 * them off, 57.
 */
export const TRIVY_SECRET_ALLOW_RULES: ReadonlyArray<{ id: string; path: RegExp; what: string }> = Object.freeze([
  { id: 'tests', path: /(^test|\/test|-test|_test|\.test)/i, what: 'a path that starts with `test` or has `/test`, `-test`, `_test` or `.test` in it, in any case (tests/, testing/, Test/, src/test_x.py, x_test.go, a.test.ts, __tests__/)' },
  { id: 'examples', path: /example/, what: 'a path with `example` in it, lower case (examples/, conf.example, counterexample.py)' },
  { id: 'vendor', path: /\/vendor\//, what: 'a file under a `vendor/` directory below the top level (pkg/vendor/; a top-level vendor/ is scanned)' },
  { id: 'usr-dirs', path: /^usr\/(?:share|include|lib)\//, what: 'a file under usr/share/, usr/include/ or usr/lib/ at the top level' },
  { id: 'locale-dir', path: /\/locales?\//, what: 'a file under a `locale/` or `locales/` directory below the top level' },
  { id: 'markdown', path: /\.md$/, what: 'a `*.md` file (lower-case extension)' },
  { id: 'node.js', path: /^opt\/yarn-v[\d.]+\//, what: 'a file under opt/yarn-v<version>/ at the top level' },
  { id: 'python', path: /^usr\/local\/lib\/python[\d.]+\//, what: 'a file under usr/local/lib/python<version>/ at the top level' },
  { id: 'dist-info', path: /\.dist-info\//, what: 'a file under a Python `*.dist-info/` directory' },
]);
/** Allow rules for paths inside container images, switched off with the others (no probe path met them). */
const TRIVY_IMAGE_ALLOW_RULE_IDS: readonly string[] = ['golang', 'rubygems', 'wordpress', 'anaconda-log'];

/**
 * What trivy's secret analyzer never reads, whatever the allow rules say (same measurement as above:
 * still not reported with every allow rule off). Not switchable, so counted in the scan's file listing.
 */
export const TRIVY_SECRET_SKIPPED_DIRS: ReadonlySet<string> = new Set(['node_modules']);
export const TRIVY_SECRET_SKIPPED_FILES: ReadonlySet<string> = new Set(['go.mod', 'go.sum', 'package-lock.json', 'yarn.lock', 'Pipfile.lock', 'Gemfile.lock', 'pnpm-lock.yaml']);
export const TRIVY_SECRET_SKIPPED_EXTS: ReadonlySet<string> = new Set(['.bin', '.deb', '.doc', '.gif', '.gz', '.jpg', '.pdf', '.png', '.rpm', '.socket', '.svg', '.tar', '.zip']);

/** The secret config that switches every built-in allow rule off. */
export function trivySecretConfigWithoutAllowRules(): string {
  return `disable-allow-rules:\n${[...TRIVY_SECRET_ALLOW_RULES.map((r) => r.id), ...TRIVY_IMAGE_ALLOW_RULE_IDS].map((id) => `  - ${id}\n`).join('')}`;
}

type Secret = NonNullable<NonNullable<TrivyResult['Results']>[number]['Secrets']>[number];
const secretKey = (target: string, s: Secret): string => `${target}\u0000${s.RuleID}\u0000${s.StartLine ?? ''}`;

/**
 * The secret findings of a second filesystem run with every built-in allow rule off, minus those of the
 * first run: what the allow rules set aside, each marked with the first rule whose path pattern matches.
 */
export function secretsSetAsideByAllowRules(first: TrivyResult, withoutAllowRules: TrivyResult): { findings: NormalizedFinding[]; byRule: Map<string, string[]> } {
  const seen = new Set<string>();
  for (const t of first.Results ?? []) for (const s of t.Secrets ?? []) seen.add(secretKey(t.Target, s));
  const findings: NormalizedFinding[] = [];
  const byRule = new Map<string, string[]>();
  for (const t of withoutAllowRules.Results ?? []) {
    const extra = (t.Secrets ?? []).filter((s) => !seen.has(secretKey(t.Target, s)));
    if (!extra.length) continue;
    const rule = TRIVY_SECRET_ALLOW_RULES.find((r) => r.path.test(t.Target));
    const ruleId = rule ? `trivy.secret-allow-${rule.id}` : 'trivy.secret-allow-other';
    const exclusion: DefaultExclusion = {
      rule: ruleId,
      why: rule
        ? 'trivy does not look for secrets in test, example, vendored, locale and documentation files, or in system and package-manager paths, which mostly hold made-up or third-party values'
        : 'one of trivy\'s built-in allow rules sets it aside',
      source: `trivy's own default: built-in secret allow rule ${rule ? `"${rule.id}"` : 'other than the path rules listed'} (reported by a second run with it switched off)`,
    };
    const parsed = parseTrivyResults({ Results: [{ ...t, Vulnerabilities: undefined, Misconfigurations: undefined, Licenses: undefined, Secrets: extra }] }, 'filesystem');
    for (const f of parsed) findings.push(withDefaultExclusion(f, exclusion));
    byRule.set(ruleId, [...(byRule.get(ruleId) ?? []), ...extra.map(() => t.Target)]);
  }
  return { findings, byRule };
}

/** The `license.ignored` list of a trivy config, or null when it sets none or cannot be read. */
export function trivyConfigIgnoredLicenses(yamlText: string): string[] | null {
  try {
    const doc = loadYaml(yamlText) as { license?: { ignored?: unknown } } | null;
    const list = doc?.license?.ignored;
    return Array.isArray(list) ? list.filter((x): x is string => typeof x === 'string') : null;
  } catch {
    return null;
  }
}

/** Whether a trivy config sets its own `license.forbidden` or `license.restricted` list. */
function setsLicenseLists(yamlText: string): boolean {
  try {
    const lic = (loadYaml(yamlText) as { license?: Record<string, unknown> } | null)?.license;
    return !!lic && (Array.isArray(lic.forbidden) || Array.isArray(lic.restricted));
  } catch {
    return false;
  }
}

/** Files of the kinds trivy's misconfiguration scanner reads, where a `trivy:ignore:` comment applies. */
const IAC_FILE = /(?:^|\/)(?:Dockerfile|Containerfile)[^/]*$|\.(?:tf|tfvars|hcl|ya?ml|json)$/i;
const INLINE_IGNORE_MAX_BYTES = 1024 * 1024;

/**
 * `trivy:ignore:<check>` comments in the target's IaC files: the misconfiguration they name is not
 * reported. Measured 2026-11-15, trivy 0.76.0: a Dockerfile with `# trivy:ignore:AVD-DS-0001` above
 * `FROM ubuntu:latest` -> DS-0001 not reported (its twin without the comment: reported), and
 * `--show-suppressed` does not list it. The comments are counted, file by file.
 */
export function countInlineIgnores(paths: readonly string[], root: string): { count: number; files: string[]; unread: number } {
  let count = 0;
  let unread = 0;
  const files: string[] = [];
  for (const abs of paths) {
    const rel = abs.startsWith(`${root}/`) ? abs.slice(root.length + 1) : abs;
    if (!IAC_FILE.test(rel)) continue;
    try {
      const read = readRegularFileSync(abs, { maxBytes: INLINE_IGNORE_MAX_BYTES, followSymlinks: true });
      if (!read.ok) { unread++; continue; }
      const n = (read.content.match(/trivy:ignore:/g) ?? []).length;
      if (n) { count += n; files.push(rel); }
    } catch {
      unread++;
    }
  }
  return { count, files, unread };
}

/** The scan target's files, target-relative, for the counts below. */
const relPaths = (listing: ScanTargetFileList): string[] => listing.paths.map((p) => (p.startsWith('/scan-target/') ? p.slice('/scan-target/'.length) : p));

/**
 * What the filesystem scan left out by default (see the measurements on the constants above). The
 * marked findings the second secret run brings are added to `findings`.
 */
async function filesystemLeftOut(fsResult: TrivyResult, findings: NormalizedFinding[], configArgs: string[]): Promise<Array<LeftOutByDefault | null>> {
  const out: Array<LeftOutByDefault | null> = [];

  const dev = findings.filter((f) => (f.metadata as { defaultExclusion?: { rule?: string } } | undefined)?.defaultExclusion?.rule === TRIVY_DEV_DEPENDENCY.rule);
  out.push(leftOutCounted({
    ...TRIVY_DEV_DEPENDENCY,
    what: 'vulnerabilities and licenses of development dependencies (packages trivy marks `Dev` in a lockfile): reported in this scan\'s dismissed findings, marked with this rule',
  }, dev.length, 'findings', dev.map((f) => f.filePath ?? '')));

  // The second secret run: every built-in allow rule off.
  let dir: string | null = null;
  let file: string | null = null;
  try {
    dir = mkdtempSync(join(tmpdir(), 'trivy-secret-'));
    file = join(dir, 'trivy-secret.yaml');
    writeFileSync(file, trivySecretConfigWithoutAllowRules(), { mode: 0o600 });
    const { stdout, stderr } = await execArgvTolerant('trivy', 'trivy',
      ['fs', '--skip-db-update', ...TRIVY_OFFLINE_FLAGS.split(' '), '--format', 'json', '--scanners', 'secret', '--secret-config', file, ...configArgs, '--quiet', '/scan-target'],
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_HEAVY_MS, homeLinks: TRIVY_HOME_LINKS },
    );
    if (!stdout.trim()) throw new Error(`trivy wrote no report${stderr.trim() ? `: ${stderr.trim().split('\n').pop()!.replace(/\s+/g, ' ').slice(0, 200)}` : ''}`);
    const { findings: setAside, byRule } = secretsSetAsideByAllowRules(fsResult, JSON.parse(stdout) as TrivyResult);
    findings.push(...setAside);
    for (const r of TRIVY_SECRET_ALLOW_RULES) {
      const paths = byRule.get(`trivy.secret-allow-${r.id}`) ?? [];
      out.push(leftOutCounted({
        rule: `trivy.secret-allow-${r.id}`,
        what: `secrets in ${r.what}: reported in this scan's dismissed findings, marked with this rule`,
        why: 'such files mostly hold made-up, example or third-party values',
        source: `trivy's own default: built-in secret allow rule "${r.id}"`,
      }, paths.length, 'findings', paths));
    }
    const other = byRule.get('trivy.secret-allow-other');
    if (other) {
      out.push(leftOutCounted({
        rule: 'trivy.secret-allow-other',
        what: 'secrets that one of trivy\'s built-in allow rules sets aside where none of the path rules above matches the file: reported in this scan\'s dismissed findings, marked with this rule',
        why: 'trivy takes the value or the path for a known non-secret',
        source: 'trivy\'s own default: its built-in secret allow rules',
      }, other.length, 'findings', other));
    }
  } catch (e) {
    out.push(leftOutUncounted({
      rule: 'trivy.secret-allow-rules',
      what: `secrets in files trivy's built-in allow rules set aside (test, example, vendor, locale, markdown and system paths); not counted in this scan: the run with the rules off failed (${(e instanceof Error ? e.message : String(e)).slice(0, 200)})`,
      why: 'such files mostly hold made-up, example or third-party values',
      source: 'trivy\'s own default: its built-in secret allow rules',
    }, 'findings'));
  } finally {
    try { if (file) unlinkSync(file); } catch { /* already gone */ }
    try { if (dir) rmdirSync(dir); } catch { /* already gone */ }
  }

  // What the secret analyzer never reads, counted in the scan's file listing.
  const listing = await enumerateScanTargetFiles('/scan-target');
  const files = relPaths(listing);
  const bound = listing.status === 'truncated' ? ' The file listing was cut at its limit, so the count is a lower bound.' : '';
  const skipRules = [
    {
      rule: 'trivy.secret-skip-node-modules',
      what: 'files under node_modules/ at any depth are not read for secrets. Not counted: the scan\'s file listing never enters dependency directories (node_modules/, vendor/, .venv/, venv/, __pycache__/, .tox/), tracked or not.',
      why: 'installed dependencies are third-party code',
      test: (f: string) => hasDirSegmentIn(f, TRIVY_SECRET_SKIPPED_DIRS),
      uncounted: true,
    },
    {
      rule: 'trivy.secret-skip-lock-files',
      what: `dependency lock files (${[...TRIVY_SECRET_SKIPPED_FILES].join(', ')}) are not read for secrets.${bound}`,
      why: 'lock files hold package hashes, which look like secrets',
      test: (f: string) => TRIVY_SECRET_SKIPPED_FILES.has(f.split('/').pop() ?? ''),
    },
    {
      rule: 'trivy.secret-skip-extensions',
      what: `files with the extensions ${[...TRIVY_SECRET_SKIPPED_EXTS].join(' ')} are not read for secrets.${bound}`,
      why: 'images, archives, packages and documents are binary formats',
      test: (f: string) => { const dot = f.lastIndexOf('.'); return dot > f.lastIndexOf('/') && TRIVY_SECRET_SKIPPED_EXTS.has(f.slice(dot)); },
    },
  ];
  for (const r of skipRules) {
    const rule = { rule: r.rule, what: r.what, why: r.why, source: 'trivy\'s own default: files its secret analyzer skips (not switchable)' };
    out.push('uncounted' in r && r.uncounted
      ? leftOutUncounted(rule, 'files')
      : listing.status === 'failed'
        ? leftOutUncounted({ ...rule, what: `${r.what} Not counted in this scan: the file listing of the target failed.` }, 'files')
        : leftOutFiles({ ...rule, countKind: listing.status === 'truncated' ? 'lower-bound' : undefined }, files, r.test));
  }
  out.push(leftOutUncounted({
    rule: 'trivy.secret-skip-binary',
    what: 'files trivy takes for binary are not read for secrets (measured: a file with a NUL byte before the token); not counted: trivy does not report which files it took for binary',
    why: 'secret patterns are text patterns',
    source: 'trivy\'s own default: its secret analyzer skips binary files',
  }, 'files'));

  // `trivy:ignore:` comments in IaC files.
  if (listing.status !== 'failed') {
    const inline = countInlineIgnores(listing.paths, '/scan-target');
    out.push(leftOutCounted({
      rule: 'trivy.misconfig-inline-ignore',
      what: 'misconfigurations named in `trivy:ignore:<check>` comments of the target\'s Dockerfiles and Terraform, YAML and JSON files are not reported; the count is of the comments'
        + (inline.unread ? ` (${inline.unread} file(s) over 1 MB or unreadable were not searched, so it is a lower bound)` : '') + bound,
      countKind: inline.unread || listing.status === 'truncated' ? 'lower-bound' : undefined,
      why: 'the repository\'s author marked those checks as accepted',
      source: 'trivy\'s own default: inline `trivy:ignore` comments (no option switches them off)',
    }, inline.count, 'comments', inline.files));
  }

  // The license settings of the shipped config.
  const configText = (() => { try { return configArgs.length ? readFileSync(configArgs[1], 'utf8') : null; } catch { return null; } })();
  const ignored = configText ? trivyConfigIgnoredLicenses(configText) : null;
  if (ignored && ignored.length) {
    const set = new Set(ignored);
    const pkgs: string[] = [];
    for (const t of fsResult.Results ?? []) {
      for (const p of t.Packages ?? []) {
        if (p.Licenses?.length && p.Licenses.every((l) => set.has(l))) pkgs.push(`${t.Target}: ${p.Name}`);
      }
    }
    out.push(leftOutCounted({
      rule: 'trivy.license-ignored',
      what: `no license finding for packages whose every license is on the ignored list (${ignored.join(', ')}); counted from the packages trivy listed. License files found by the full license scan with such a license are not counted`,
      countKind: 'partial',
      why: 'permissive licenses carry no review obligation and buried the findings that do',
      source: 'scanner-configs/trivy.yaml license.ignored',
    }, pkgs.length, 'packages', pkgs));
  }
  if (configText && setsLicenseLists(configText)) {
    const unknown: string[] = [];
    for (const t of fsResult.Results ?? []) for (const l of t.Licenses ?? []) if (l.Category === 'unknown') unknown.push(`${l.PkgName || l.FilePath || t.Target}: ${l.Name}`);
    out.push(leftOutCounted({
      rule: 'trivy.license-lists-replaced',
      what: 'license findings reported in category `unknown` (severity info): the shipped forbidden and restricted lists replace trivy\'s own, so a license trivy itself classes forbidden or restricted that the shipped lists do not name (measured: WTFPL, LGPL-2.1) is reported as unknown. These findings are in the scan; the count is of them',
      why: 'the shipped lists name the licenses this product treats as forbidden (AGPL) and restricted (GPL, SSPL, BSL, EUPL)',
      source: 'scanner-configs/trivy.yaml license.forbidden, license.restricted',
    }, unknown.length, 'findings', unknown));
  }
  out.push(leftOutUncounted({
    rule: 'trivy.license-confidence',
    what: 'license texts that trivy\'s full license scan matches with a confidence below 0.9 are not reported; not counted: trivy does not report them',
    why: 'a weak match names the wrong license',
    source: 'trivy\'s own default: license.confidencelevel 0.9 (the shipped config sets none)',
  }, 'licenses'));
  return out;
}

export async function runTrivy(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const rawOutputParts: string[] = [];
  const scannedTargets: string[] = [];
  const packageTypes: Set<string> = new Set();

  // containerImage is attacker-influenced: one argv element, never a shell word.
  let imageRef: string | null = null;
  if (jobData.containerImage) {
    const imageCheck = validateImageRef(jobData.containerImage);
    if (!imageCheck.ok) return rejectedInputResult('trivy', imageCheck.error, startTime);
    imageRef = imageCheck.ref;
  }

  try {
    // 1. Always run filesystem scan
    const configArgs = existsSync('/configs/trivy.yaml') ? ['--config', '/configs/trivy.yaml'] : [];
    // TRIVY_OFFLINE_FLAGS: no request for a Maven repository a pom.xml names, no
    // checks-bundle download, no version check or telemetry (measured in the
    // egress catcher, README "What leaves the scanner container").
    const { stdout: fsStdout, stderr: fsStderr } = await execArgvTolerant('trivy', 'trivy',
      ['fs', '--skip-db-update', ...TRIVY_OFFLINE_FLAGS.split(' '), '--format', 'json', '--scanners', 'vuln,misconfig,secret,license', '--list-all-pkgs',
        '--include-dev-deps', '--severity', 'CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN', ...configArgs, '--quiet', '/scan-target'],
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_HEAVY_MS, homeLinks: TRIVY_HOME_LINKS },
    );

    // trivy stopped before writing a report. Say why in trivy's own words: without
    // this the failure surfaced as JSON.parse's "Unexpected end of JSON input", which
    // named nothing (measured 2026-11-13: a `cache.dir` in /configs/trivy.yaml hid the
    // baked database and every scan ended that way).
    if (!fsStdout.trim()) {
      const lines = fsStderr.split('\n').map((l) => l.trim()).filter(Boolean);
      const reason = lines.find((l) => /\bFATAL\b/.test(l)) ?? lines[lines.length - 1];
      throw new Error(`trivy wrote no report${reason ? `: ${reason.replace(/\s+/g, ' ').slice(0, 300)}` : ''}`);
    }

    const fsResult: TrivyResult = JSON.parse(fsStdout);
    rawOutputParts.push(trivyReportForStorage(fsStdout, fsResult));
    findings.push(...parseTrivyResults(fsResult, 'filesystem', true));
    const leftOut = await filesystemLeftOut(fsResult, findings, configArgs);

    if (fsResult.Results) {
      for (const r of fsResult.Results) {
        scannedTargets.push(r.Target);
        if (r.Type) packageTypes.add(r.Type);
      }
    }

    // 2. If containerImage is set, ALSO run image scan and merge findings
    /** Why the configured image scan produced no report, when it did not. */
    let imageScanFailure: string | null = null;
    if (imageRef) {
      logger.info({ image: jobData.containerImage }, 'Running additional Trivy image scan');
      let imgStderr = '';
      try {
        const { stdout: imgStdout, stderr } = await execArgvTolerant('trivy',
          'trivy',
          ['image', '--skip-db-update', ...TRIVY_OFFLINE_FLAGS.split(' '), '--format', 'json', '--scanners', 'vuln,misconfig,secret,license', '--list-all-pkgs',
            '--severity', 'CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN', '--quiet', imageRef],
          // DOCKER_HOST etc.: a local image is read from the daemon the worker is configured for.
          { maxBuffer: 50 * 1024 * 1024, timeout: 120000, homeLinks: TRIVY_HOME_LINKS, env: dockerCliVars() }
        );
        imgStderr = stderr;

        const imgResult: TrivyResult = JSON.parse(imgStdout);
        rawOutputParts.push(trivyReportForStorage(imgStdout, imgResult));
        const imageFindings = parseTrivyResults(imgResult, 'image');
        findings.push(...imageFindings);

        if (imgResult.Results) {
          for (const r of imgResult.Results) {
            scannedTargets.push(`[image] ${r.Target}`);
            if (r.Type) packageTypes.add(r.Type);
          }
        }

        logger.info({ imageFindingsCount: imageFindings.length, image: jobData.containerImage }, 'Trivy image scan completed');
      } catch (imgError) {
        // Measured: an image trivy cannot find exits 1, prints nothing on stdout
        // and a `FATAL ... unable to find the specified image` line on stderr.
        const fatal = imgStderr.split('\n').find((l) => /\bFATAL\b/.test(l))?.trim();
        imageScanFailure = scrubDiagnostic(fatal || (imgError instanceof Error ? imgError.message : 'trivy image scan failed'));
        logger.warn({ error: imageScanFailure, image: jobData.containerImage }, 'Trivy image scan failed (filesystem scan results preserved)');
      }
    }
    const imageScanned = !!imageRef && !imageScanFailure;

    logger.info({ findingsCount: findings.length }, 'Trivy scan completed');

    return {
      scanner: 'trivy',
      success: true,
      // The configured image was NOT scanned: the filesystem findings stand, but
      // the result must not read as covering the image.
      ...(imageScanFailure
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint: `The container image ${jobData.containerImage} was NOT scanned by trivy (only the filesystem was). trivy said: ${imageScanFailure.slice(0, 300)}`,
          }
        : {}),
      findings,
      duration: Date.now() - startTime,
      rawOutput: rawOutputParts.join('\n---\n'),
      evidence: {
        filesAnalyzed: scannedTargets.length,
        rulesEvaluated: 4, // vuln, misconfig, secret, license scanners
        checksPerformed: [
          'Vulnerability scanning', 'Misconfiguration detection', 'Secret detection', 'License compliance',
          ...(imageScanned ? [`Container image scan: ${jobData.containerImage}`] : []),
        ],
        scanScope: `Scanned ${scannedTargets.length} target(s): ${[...packageTypes].join(', ') || 'filesystem'}${imageScanned ? ` + image ${jobData.containerImage}` : imageScanFailure ? ` (image ${jobData.containerImage} NOT scanned)` : ''}`,
        targetsAnalyzed: scannedTargets.slice(0, 20),
        configuration: `trivy vulnerability DB baked into the image (updated ${trivyDbUpdatedAt() ?? 'unknown'}), not updated at scan time`,
        leftOut: leftOutList(...leftOut, ...(imageScanned ? [leftOutUncounted({
          rule: 'trivy.image-secret-allow-rules',
          what: `secrets in paths of the container image ${jobData.containerImage} that trivy's built-in allow rules match (tests, examples, vendor, usr/share, usr/lib, Go, Python, Ruby and Node install paths, ...); not counted: only the filesystem scan is repeated with the rules off`,
          why: 'system and package-manager paths in an image hold third-party files',
          source: 'trivy\'s own default: its built-in secret allow rules',
        }, 'findings')] : [])),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Trivy scan failed');
    return {
      scanner: 'trivy',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
