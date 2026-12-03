import { readdirSync, type Dirent } from 'fs';
import { readFile, writeFile, mkdir } from 'fs/promises';
import { createHash } from 'crypto';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import { runTool } from './run-tool.js';
import { redactUrlUserinfo, scrubDiagnostic } from './scrub-diagnostic.js';
import { withScanTempDir } from './report-files.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';

const logger = createLogger('scanner-nuclei');

interface NucleiResult {
  'template-id': string;
  'template-path': string;
  info: {
    name: string;
    author: string[];
    tags: string[];
    severity: string;
    description?: string;
    reference?: string[];
    classification?: {
      'cve-id'?: string[];
      'cwe-id'?: string[];
    };
  };
  host: string;
  matched: string;
  'matched-at': string;
  'extracted-results'?: string[];
  timestamp: string;
}

function mapSeverity(nucleiSeverity: string): Severity {
  const map: Record<string, Severity> = {
    critical: 'critical',
    high: 'high',
    medium: 'medium',
    low: 'low',
    info: 'info',
  };
  return map[nucleiSeverity.toLowerCase()] || 'info';
}

/**
 * The ONE non-JSON line nuclei is permitted to write to stdout.
 *
 * Measured (`od -c`, 63 bytes, exit 0):
 *   `[WRN] Loading 1 unsigned templates for scan. Use with caution.\n`
 *
 * `/configs/nuclei-custom` is a first-party UNSIGNED ruleset that discovery is
 * required to keep loaded, so this warning is emitted on **every** scan. Two
 * consequences, both load-bearing:
 *
 *  1. **nuclei's stdout is never empty in production.** It has a permanent
 *     63-byte floor, so a byte-count non-vacuity gate over it can never fire —
 *     not "rarely", never. Nor can the degeneracy gate: 63 bytes of warning text
 *     is not a degenerate frame. The template count off STDERR is this scanner's
 *     only usable non-vacuity signal.
 *  2. It must be matched EXPLICITLY and counted, not pattern-swallowed. The
 *     previous parser had a bare `catch { // Skip malformed JSON lines }` over
 *     this stream — this spec's own defect class, one layer inside the parser —
 *     and that silent catch is what let nuclei's `flag provided but not defined:
 *     -json` fatal (37 bytes, exit 2, on STDOUT) read as a clean scan.
 */
const TOLERATED_NON_JSON_LINE = /^\[WRN\] Loading \d+ unsigned templates? for scan\. Use with caution\.$/;

/** `[INF] Templates loaded for current scan: N`, measured on STDERR (not stdout). */
const TEMPLATES_LOADED = /Templates loaded for current scan:\s*(\d+)/;

/**
 * ADV-G4 — the addresses nuclei gave up on, off STDERR.
 *
 * `Templates loaded for current scan: N` proves nuclei loaded RULES. It does not
 * prove the TARGET answered, and those are different claims. Measured against a
 * closed port (`codehardener-scanner-1`, nuclei v3.7.0, full template root):
 *
 *   unreachable http://127.0.0.1:1  → exit 0, stdout 0 B, templates 10725,
 *                                     "Scan completed ... No results found."
 *
 * Every guard in this file passed — rulesEvaluated 10725 > 0, no rejected lines,
 * zero records — and the scanner returned `success: true` with zero findings. A
 * dead host was reported as a clean DAST scan.
 *
 * The discriminator is NOT the presence of this line. Measured on a REACHABLE
 * target (http://backend:4000/health, exit 0, 4025 B of real findings) the same
 * line appears TWICE, naming `backend:4040` and `backend:5814` — other ports
 * that templates probe. Failing on the marker alone would fail healthy scans.
 * What separates the two cases is WHICH address was abandoned: only in the
 * unreachable run was it the scan target's own `host:port`.
 */
const SKIPPED_ADDRESS = /Skipped (\S+) from target list as found unresponsive permanently/g;

/**
 * Every `host:port` spelling nuclei might print for a target URL, lower-cased.
 *
 * The default-port half is MEASURED, not inferred: `-u http://backend` (no
 * explicit port, port 80 closed) is reported as `Skipped backend:80`, so nuclei
 * names the scheme's default port rather than a bare hostname.
 *
 * ── Why this returns a SET rather than one string (gate (e) re-review) ───────
 * The first version of this used `new URL(targetUrl).hostname` alone and FAILED
 * OPEN, which is worse than not having the guard: the report reads clean. The
 * WHATWG parser NORMALISES the host, while nuclei is handed the RAW `targetUrl`
 * (`args = ['-u', targetUrl]`) and Go's `net/url` does not. Measured in
 * `codehardener-scanner-1`: `nuclei -u http://BACKEND:4040/` prints
 * `Skipped BACKEND:4040 from target list` — uppercase preserved — while the
 * parser yielded `backend:4040`, so the lookup missed and a dead target was
 * reported clean again. Node-verified divergences:
 *
 *   http://Backend:4000            → backend:4000            (case folded)
 *   http://exämple.com/            → xn--exmple-cua.com:80   (punycoded)
 *   http://[0:0:0:0:0:0:0:1]:8080/ → [::1]:8080              (IPv6 compressed)
 *
 * So BOTH spellings are offered: the normalised one and the URL's raw authority.
 * Matching is case-insensitive on both sides. A guard for a fail-open defect
 * must not itself fail open — that is the defect class this file is about.
 */
function targetAddressCandidates(targetUrl: string): string[] {
  const candidates = new Set<string>();
  const defaultPort = /^https:/i.test(targetUrl) ? '443' : '80';

  try {
    const url = new URL(targetUrl);
    const port = url.port || (url.protocol === 'https:' ? '443' : '80');
    candidates.add(`${url.hostname}:${port}`.toLowerCase());
  } catch {
    // Unparseable by WHATWG rules — the raw authority below is then the only
    // spelling available, which is exactly the case that most needs it.
  }

  // `scheme://[user:pass@]authority[/path?query#frag]`, taken verbatim.
  const match = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?([^/?#]+)/i.exec(targetUrl);
  if (match) {
    const authority = match[1];
    // A port is present only if the last `:` falls OUTSIDE an IPv6 literal's
    // brackets. `[::1]` has colons but no port; `[::1]:8080` and `host:80` do.
    const closingBracket = authority.lastIndexOf(']');
    const lastColon = authority.lastIndexOf(':');
    const hasPort = lastColon !== -1 && lastColon > closingBracket;
    candidates.add((hasPort ? authority : `${authority}:${defaultPort}`).toLowerCase());
  }

  return [...candidates];
}

/** File extensions nuclei accepts as a template. */
const TEMPLATE_EXTENSIONS = ['.yaml', '.yml'];

/**
 * Walk far enough to answer "does this directory hold at least one template?",
 * and no further.
 *
 * Returns on the FIRST match, so the 13,510-file upstream store costs one
 * directory read, not a full walk. The depth and entry caps bound the negative
 * case, which is the one that has to walk.
 */
function holdsTemplate(dir: string, depth = 0, budget = { entries: 5000 }): boolean {
  if (depth > 4 || budget.entries <= 0) return false;

  let entries: Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    // Absent, unreadable, or not a directory. Not a template root.
    return false;
  }

  const subdirs: string[] = [];
  for (const entry of entries) {
    if (budget.entries-- <= 0) return false;
    if (entry.isDirectory()) {
      subdirs.push(join(dir, entry.name));
    } else if (TEMPLATE_EXTENSIONS.some((ext) => entry.name.endsWith(ext))) {
      return true;
    }
  }

  return subdirs.some((sub) => holdsTemplate(sub, depth + 1, budget));
}

/**
 * Resolve every template root that actually holds templates.
 *
 * ── Discovery, not a pinned path ────────────────────────────────────────────
 * The upstream store is NOT hard-coded. Hard-coding an install path is the
 * defect REQ-SB-074 exists to remove from `zap.ts`, and repeating it here would
 * be the same mistake with a different constant. The store is found where the
 * nuclei installer puts it — under the running user's home — so the same code
 * resolves it whoever the scanner runs as.
 *
 * ── Discovery is ADDITIVE, and that is the point ────────────────────────────
 * Every candidate that holds >=1 template contributes its own `-t`. A
 * first-match-wins resolver would bind to the 13,510-template upstream store and
 * **silently drop** `/configs/nuclei-custom/ai-code-checks.yaml` (10,149 bytes),
 * a first-party ruleset — a vacuous-success failure of exactly the class this
 * work exists to remove, one layer up.
 *
 * ── Why the emptiness check is "holds a template", not `existsSync` ─────────
 * `existsSync('/nuclei-templates')` is *true* for a directory containing only
 * `.gitkeep`. The old guard passed, `-t /nuclei-templates/` contributed zero
 * templates, and nuclei reported a clean scan of a live target.
 */
/**
 * The pinned nuclei-templates release the scanner image unpacks, world-readable
 * (Dockerfile.scanner, `org.codehardener.nuclei-templates.path`). The build used
 * to run `nuclei -update-templates` as root, into /root/nuclei-templates, which
 * the `scanner` user cannot read, so no template was ever found in the image.
 */
export const IMAGE_NUCLEI_TEMPLATES = '/opt/nuclei-templates';

/**
 * Where templates are looked for when NUCLEI_TEMPLATES_DIR is not set.
 * `~/nuclei-templates` is NOT one: it is where nuclei installs the newest,
 * unpinned templates on its first networked run (measured in the scanner image), so
 * it would add an un-hashed set beside the pinned one. `-duc` stops that
 * install; dropping the root means a store left by an older run is not read.
 */
export function defaultTemplateCandidates(): string[] {
  return [
    // Container mount point for an operator-supplied template set.
    '/nuclei-templates',
    // The release baked into the scanner image. nuclei loads a template ID once
    // however many roots carry it, so this adds to a mounted set safely.
    IMAGE_NUCLEI_TEMPLATES,
    // First-party ruleset baked into the scanner image (D4 — must stay additive).
    '/configs/nuclei-custom',
  ];
}

/**
 * Template tags excluded by default: fuzz, dos and intrusive are the long,
 * noisy templates (fuzzing, denial-of-service, state-changing requests).
 * A full run measured 298 s against a loopback node server and was killed at
 * the 300 s limit against a Python one (both loopback, in the image). About 180 s of
 * that was nuclei waiting on its open stdin (fixed in execFileNoThrow). Since
 * that fix, measured in the image: default 10,350 templates, 96-97 s (node) and
 * 205-218 s (Python); full set (11,003 loaded for an http target) 105 s and 231 s.
 * NUCLEI_FULL_TEMPLATES=1 runs the full set.
 */
export const NUCLEI_DEFAULT_EXCLUDED_TAGS = 'fuzz,dos,intrusive';
/**
 * Per-request timeout (s) and retries. Measured in the scanner image, offline,
 * with the default exclusions (10,350 templates, ~16,000 requests): a loopback
 * node server took 89 s at either timeout; a loopback Python stdlib server, which
 * leaves some requests unanswered, took 374-380 s at nuclei's default 10 s and
 * 220-229 s at 5 s, so 5 s is what keeps it inside the 300 s limit. Retries stay
 * at nuclei's default of 1 (0 saved under 10 s).
 */
export const NUCLEI_REQUEST_TIMEOUT_S = '5';
export const NUCLEI_RETRIES = '1';

/**
 * What keeps a default scan on the target:
 *  - only templates classified when the image was built run: the pinned store
 *    (`imageTemplates`) and the first-party ruleset, checked against its pinned
 *    hash (NUCLEI_FIRST_PARTY). Operator template roots (`operatorMount`,
 *    `NUCLEI_TEMPLATES_DIR`, anything else under `firstPartyDir`) are NOT
 *    loaded unless NUCLEI_OPERATOR_TEMPLATES=1, and then they run as written:
 *    nothing classifies them, and nothing keeps them on the target.
 *  - `offTargetList`: written at image build by nuclei-scope-cli.js, the
 *    store's templates that are not provably on-target (nuclei-scope.ts), passed
 *    with `-et`.
 *  - NUCLEI_EXCLUDED_PROTOCOLS with `-ept`, so they are excluded in every root.
 *  - `resolvConf`: nuclei resolves names with its own list of public resolvers
 *    (8.8.8.8, 1.1.1.1, ...), not the container's; `-r` pins it to the
 *    nameservers in this file, and `-sr` keeps the system resolver as fallback.
 *  - `-dr`: no http template follows a redirect (NUCLEI_REDIRECTS=1 lets them).
 * NUCLEI_OFF_TARGET=1 drops `-et`, `-ept` and `-r`/`-sr`.
 * Paths are an object so tests can point them at fixtures.
 */
export const NUCLEI_SCOPE_PATHS = {
  /** The root `offTargetList` was generated for (IMAGE_NUCLEI_TEMPLATES). */
  imageTemplates: IMAGE_NUCLEI_TEMPLATES,
  offTargetList: '/opt/nuclei-templates.off-target.txt',
  resolvConf: '/etc/resolv.conf',
  /** Where docker-compose mounts an operator template set (`./nuclei-templates`). */
  operatorMount: '/nuclei-templates',
  /** Where the first-party ruleset is mounted (`./scanner-configs/nuclei-custom`). */
  firstPartyDir: '/configs/nuclei-custom',
};

/**
 * The first-party ruleset, `scanner-configs/nuclei-custom/ai-code-checks.yaml`.
 * It reaches the container through the `./scanner-configs` mount, where an
 * operator can edit it, so a default scan loads it only when its content has
 * this hash (the shipped file, classified on-target by nuclei-scope.test.ts),
 * and loads a copy of it from the scan's own temp dir, never the mount.
 */
export const NUCLEI_FIRST_PARTY = {
  file: 'ai-code-checks.yaml',
  sha256: '49e27369e3cbebb781b116133e07d60cddf91c148f67efa58d3f26f11bd912a5',
};

/** True for a directory holding anything but a `.gitkeep`/`.keep` placeholder. */
function hasEntries(dir: string): boolean {
  try {
    return readdirSync(dir).some((n) => n !== '.gitkeep' && n !== '.keep');
  } catch {
    return false;
  }
}

export interface TemplatePlan {
  /** The `-t` roots. */
  roots: string[];
  /** The roots in `roots` that are operator template sets (NUCLEI_OPERATOR_TEMPLATES=1 only). */
  operator: string[];
  /** Operator template sources present but not loaded, each named with why. */
  ignored: string[];
}

/**
 * Which template roots this scan loads. By default: the pinned store and a
 * verified copy of the first-party ruleset, and every operator source that
 * holds something is named in `ignored`. With NUCLEI_OPERATOR_TEMPLATES=1
 * (exactly `1`): the roots resolveTemplateRoots() finds, operator roots
 * included, run as written.
 */
export async function planTemplateRoots(dir: string): Promise<TemplatePlan> {
  if (process.env.NUCLEI_OPERATOR_TEMPLATES === '1') {
    const roots = resolveTemplateRoots();
    return { roots, operator: roots.filter((r) => r !== NUCLEI_SCOPE_PATHS.imageTemplates), ignored: [] };
  }
  const roots: string[] = [];
  const ignored: string[] = [];
  if (holdsTemplate(NUCLEI_SCOPE_PATHS.imageTemplates)) roots.push(NUCLEI_SCOPE_PATHS.imageTemplates);

  const fpDir = NUCLEI_SCOPE_PATHS.firstPartyDir;
  const fpFile = join(fpDir, NUCLEI_FIRST_PARTY.file);
  let fpText: Buffer | null = null;
  try { fpText = await readFile(fpFile); } catch { /* not mounted: nothing to load */ }
  if (fpText) {
    if (createHash('sha256').update(fpText).digest('hex') === NUCLEI_FIRST_PARTY.sha256) {
      const copyDir = join(dir, 'first-party');
      await mkdir(copyDir, { recursive: true });
      await writeFile(join(copyDir, NUCLEI_FIRST_PARTY.file), fpText, { mode: 0o600 });
      roots.push(copyDir);
    } else {
      ignored.push(`${fpFile} (it differs from the shipped first-party ruleset)`);
    }
  }
  let others: string[] = [];
  try { others = readdirSync(fpDir).filter((n) => n !== NUCLEI_FIRST_PARTY.file && n !== '.gitkeep' && n !== '.keep'); } catch { /* absent */ }
  if (others.length > 0) ignored.push(`${fpDir} (${others.length} other entr${others.length === 1 ? 'y' : 'ies'})`);

  const envDir = process.env.NUCLEI_TEMPLATES_DIR;
  if (envDir && envDir.trim() !== '') ignored.push(`NUCLEI_TEMPLATES_DIR=${envDir.slice(0, 200)}`);
  if (hasEntries(NUCLEI_SCOPE_PATHS.operatorMount)) ignored.push(`${NUCLEI_SCOPE_PATHS.operatorMount} (the ./nuclei-templates mount)`);
  return { roots, operator: [], ignored };
}
export const NUCLEI_EXCLUDED_PROTOCOLS = 'dns,whois,javascript,code,headless';

/** `nameserver` entries of a resolv.conf, as nuclei resolver lines (`ip:53`). */
export function resolversFromResolvConf(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split('\n')) {
    const m = /^\s*nameserver\s+(\S+)/.exec(line);
    if (!m) continue;
    const ip = m[1].replace(/%.*$/, '');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) out.push(`${ip}:53`);
    else if (/^[0-9a-fA-F:]+$/.test(ip) && ip.includes(':')) out.push(`[${ip}]:53`);
  }
  return out;
}

interface ScopeArgs { args: string[]; note: string }

/**
 * The argv that keeps nuclei on the target, written into `dir`, or an error
 * string when that cannot be guaranteed (then nuclei is not run).
 */
async function onTargetArgs(templateRoots: string[], dir: string): Promise<ScopeArgs | { error: string }> {
  let resolvConf = '';
  try { resolvConf = await readFile(NUCLEI_SCOPE_PATHS.resolvConf, 'utf8'); } catch { /* reported below */ }
  const resolvers = resolversFromResolvConf(resolvConf);
  if (resolvers.length === 0) {
    return { error: `no nameserver in ${NUCLEI_SCOPE_PATHS.resolvConf} to pin nuclei's DNS to, so nuclei was NOT run (its built-in resolvers are public servers that would receive the target's name)` };
  }
  const args: string[] = [];
  const resolversFile = join(dir, 'resolvers.txt');
  await writeFile(resolversFile, `${resolvers.join('\n')}\n`, { mode: 0o600 });
  args.push('-r', resolversFile, '-sr', '-ept', NUCLEI_EXCLUDED_PROTOCOLS);
  let imageExcluded = 0;
  for (const root of templateRoots) {
    if (root === NUCLEI_SCOPE_PATHS.imageTemplates) {
      try {
        // No separate access() check first: a missing list makes readFile throw into the catch below.
        const list = await readFile(NUCLEI_SCOPE_PATHS.offTargetList, 'utf8');
        imageExcluded = list.split('\n').filter(Boolean).length;
      } catch {
        return { error: `the image's off-target template list (${NUCLEI_SCOPE_PATHS.offTargetList}) is missing, so nuclei was NOT run (without it, templates that call third-party hosts would run)` };
      }
      if (imageExcluded === 0) return { error: `the image's off-target template list (${NUCLEI_SCOPE_PATHS.offTargetList}) is empty, so nuclei was NOT run` };
      args.push('-et', NUCLEI_SCOPE_PATHS.offTargetList);
    }
  }
  return {
    args,
    note: `off-target templates excluded (${imageExcluded} from the image's list), `
      + `protocols ${NUCLEI_EXCLUDED_PROTOCOLS} excluded, DNS only through the container's resolver (${resolvers.join(', ')}); NUCLEI_OFF_TARGET=1 runs them`,
  };
}

export function resolveTemplateRoots(): string[] {
  const override = process.env.NUCLEI_TEMPLATES_DIR;
  const candidates = override
    ? override.split(',').map((p) => p.trim()).filter(Boolean)
    : defaultTemplateCandidates();

  const resolved: string[] = [];
  for (const candidate of candidates) {
    if (holdsTemplate(candidate)) resolved.push(candidate);
  }
  return resolved;
}

interface ParsedStdout {
  records: NucleiResult[];
  /** Count of the ONE tolerated non-JSON line, matched explicitly. */
  toleratedLines: number;
  /** Every other line stdout held that is neither JSONL nor the tolerated warning. */
  rejectedLines: string[];
}

function parseNucleiStdout(stdout: string): ParsedStdout {
  const parsed: ParsedStdout = { records: [], toleratedLines: 0, rejectedLines: [] };

  for (const line of stdout.split('\n')) {
    const trimmed = line.trim();
    if (trimmed === '') continue;

    if (TOLERATED_NON_JSON_LINE.test(trimmed)) {
      parsed.toleratedLines++;
      continue;
    }

    try {
      parsed.records.push(JSON.parse(trimmed) as NucleiResult);
    } catch {
      // NOT swallowed. nuclei is known to route fatals to stdout, so an
      // unparseable line here is the shape a dead scanner takes.
      parsed.rejectedLines.push(trimmed);
    }
  }

  return parsed;
}

/**
 * The notice for operator templates: not loaded (named, with why), or loaded
 * as written. Empty when there are none.
 */
export function operatorTemplateNotice(plan: TemplatePlan): string {
  if (plan.ignored.length > 0) {
    return `Operator nuclei templates were NOT loaded: ${plan.ignored.join('; ')}. A default scan runs only the pinned template store and the shipped first-party ruleset. `
      + 'NUCLEI_OPERATOR_TEMPLATES=1 runs operator templates as written, with no guarantee about what they contact.';
  }
  if (plan.operator.length > 0) {
    return `Operator nuclei templates ran as written (NUCLEI_OPERATOR_TEMPLATES=1): ${plan.operator.join(', ')}. Nothing classified them; what they contact is the operator's responsibility.`;
  }
  return '';
}

export async function runNuclei(jobData: ScanJobData): Promise<ScannerResult> {
  return withScanTempDir('nuclei', async (dir) => {
    const plan = await planTemplateRoots(dir);
    const notice = operatorTemplateNotice(plan);
    if (notice) logger.warn({ ignored: plan.ignored, operator: plan.operator }, notice);
    const result = await runNucleiIn(jobData, dir, plan.roots, notice);
    // On every result, skipped or not: a template set someone put in place
    // and that did not run must not be found out by its findings never appearing.
    if (notice) result.skipHint = result.skipHint ? `${result.skipHint} ${notice}` : notice;
    return result;
  });
}

async function runNucleiIn(jobData: ScanJobData, scopeDir: string, templateRoots: string[], operatorNotice: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  // Nuclei is for DAST - only run if we have a URL target
  const targetUrl = jobData.targetUrl;
  if (!targetUrl || !targetUrl.startsWith('http')) {
    logger.info('No target URL provided, skipping Nuclei DAST scan');
    return {
      scanner: 'nuclei',
      success: true,
      skipped: true,
      skipReason: 'no_target_url',
      skipHint: 'Add Application URL in Project Settings to enable DAST scanning',
      findings: [],
      duration: Date.now() - startTime,
    };
  }

  if (templateRoots.length === 0) {
    // A template-less nuclei is not a clean scan — it is a scan that asked no
    // questions. Reported LOUDLY rather than as a green zero-finding run.
    logger.error('Nuclei: no template root holds any templates');
    return {
      scanner: 'nuclei',
      success: true,
      skipped: true,
      skipReason: 'no_scanner_templates',
      skipHint:
        'No nuclei template root containing at least one .yaml/.yml template could be resolved. '
        + 'Rebuild the scanner image, or set NUCLEI_OPERATOR_TEMPLATES=1 with NUCLEI_TEMPLATES_DIR.',
      findings: [],
      duration: Date.now() - startTime,
    };
  }

  const hasAuth = !!(jobData.authConfig?.loginUrl);

  try {
    // ── The invocation, exactly ─────────────────────────────────────────────
    // `-jsonl`, not `-json`: nuclei v3 removed `-json` and rejects it with
    //   `flag provided but not defined: -json` — 37 bytes on STDOUT, exit 2.
    // `-omit-raw` is REQUIRED, not cosmetic: without it each JSONL record embeds
    //   the full HTTP request and response (~6 KB for one observed finding),
    //   which balloons rawOutput and the maxBuffer on any real target.
    // `-silent` is DROPPED: it suppresses the very stderr line that proves the
    //   scan was non-vacuous. `-nc` (no colour) keeps that line parseable.
    // `-severity critical,high,medium,low` is DROPPED, and this is the single
    //   most consequential flag change here. Measured against the same target:
    //   with the filter, 6,828 templates and 0 findings; without it, 10,618
    //   templates and 3 findings — every one of them severity `info`. The filter
    //   discarded the entire result set of a real target while still exiting 0,
    //   and cut coverage by 35.7% (3,790 templates) invisibly. Severity is NOT
    //   lost: `mapSeverity(result.info.severity)` below tags each finding with
    //   its own severity, so filtering happens downstream where it is a visible
    //   product decision rather than an invisible CLI default.
    // `-duc`: never update or install templates. Without it a networked run
    //   installs the newest release into ~/nuclei-templates.
    // `-ni`: no Interactsh. Without it nuclei registers with a public
    //   Interactsh server (oast.online and its siblings, run by a third party)
    //   and its out-of-band payloads make the target call that server, so
    //   details of a private target leave the scanner. NUCLEI_INTERACTSH=1
    //   (exactly `1`) turns out-of-band testing back on.
    // Off-target templates, protocols and resolvers: see NUCLEI_SCOPE_PATHS.
    //   NUCLEI_OFF_TARGET=1 (exactly `1`) runs them, as stock nuclei does.
    // `-dr`: no http template follows a redirect, whatever its `redirects:`
    //   says (`true`, or `yes`, which nuclei also reads as true), so a target
    //   that redirects off-host causes no request to that host.
    //   NUCLEI_REDIRECTS=1 (exactly `1`) leaves redirects to the templates.
    const full = process.env.NUCLEI_FULL_TEMPLATES === '1';
    const interactsh = process.env.NUCLEI_INTERACTSH === '1';
    const offTarget = process.env.NUCLEI_OFF_TARGET === '1';
    const redirects = process.env.NUCLEI_REDIRECTS === '1';
    const args = ['-u', targetUrl];
    for (const root of templateRoots) args.push('-t', root);
    args.push('-duc', '-jsonl', '-nc', '-omit-raw', '-rate-limit', '150', '-timeout', NUCLEI_REQUEST_TIMEOUT_S, '-retries', NUCLEI_RETRIES);
    if (!full) args.push('-etags', NUCLEI_DEFAULT_EXCLUDED_TAGS);
    if (!interactsh) args.push('-ni');
    if (!redirects) args.push('-dr');
    let scopeNote = 'off-target templates and protocols run, and nuclei uses its own public resolvers (NUCLEI_OFF_TARGET=1)';
    if (!offTarget) {
      const scope = await onTargetArgs(templateRoots, scopeDir);
      if ('error' in scope) {
        return { scanner: 'nuclei', success: false, findings: [], duration: Date.now() - startTime, error: scope.error };
      }
      args.push(...scope.args);
      scopeNote = scope.note;
    }

    // nuclei gets no variable of its own: it reads NUCLEI_TEMPLATES_DIR as its
    // templates directory, PDCP_API_KEY + ENABLE_CLOUD_UPLOAD make it upload
    // the results, and XDG_CONFIG_HOME/HOME choose the config file it reads on
    // every run (`include-templates:`, `workflows:`, `proxy:`; measured, nuclei
    // 3.11.1, even with `-config`). runTool's environment is the allow-listed
    // one, with a fresh, empty home for this run (tool-env.ts).
    const run = await runTool('nuclei', 'nuclei', args, {
      maxBuffer: 50 * 1024 * 1024,
      timeout: 300000,
    });

    if (!run.success) {
      logger.error({ failureReason: run.failureReason, error: run.error }, 'Nuclei scan failed');
      return {
        scanner: 'nuclei',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: run.stdout || run.stderr,
        error: run.error,
      };
    }

    // ── Non-vacuity evidence, off STDERR ────────────────────────────────────
    // Measured: stderr carries the banner, the version line, and
    // `[INF] Templates loaded for current scan: N` (475 B stderr vs 63 B stdout,
    // exit 0). This count — not a byte count of stdout — is the only evidence
    // this scanner can offer that it asked the target anything.
    const match = TEMPLATES_LOADED.exec(run.stderr);
    const rulesEvaluated = match ? Number(match[1]) : null;

    const parsed = parseNucleiStdout(run.stdout);

    if (parsed.rejectedLines.length > 0) {
      return {
        scanner: 'nuclei',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: run.stdout,
        error:
          `nuclei wrote ${parsed.rejectedLines.length} line(s) to its JSONL stream that are neither `
          + 'a JSON record nor the known unsigned-template warning. nuclei routes fatal errors to '
          + 'stdout, so these are treated as a failure rather than skipped: '
          // Joined WHOLE, then scrubbed and cut once with a marker: slicing each
          // line first could cut a secret off from the delimiter its redaction
          // rule needs, and these lines are attacker-influenced stdout.
          + scrubDiagnostic(parsed.rejectedLines.slice(0, 5).join(' | '), 1000),
      };
    }

    // ── ADV-G4: rules loaded is not the same claim as target answered ───────
    // Guarded on zero records for the same reason the banner check below is: if
    // nuclei produced findings for this target then it plainly reached it, and a
    // late-scan abandonment must not retract evidence we already hold.
    const candidates = targetAddressCandidates(targetUrl);
    if (candidates.length > 0 && parsed.records.length === 0) {
      // Lower-cased on INSERT as well as on lookup: nuclei echoes the operator's
      // own spelling of the host, so neither side can be assumed canonical.
      const abandoned = new Set<string>();
      for (const [, addr] of run.stderr.matchAll(SKIPPED_ADDRESS)) abandoned.add(addr.toLowerCase());

      const address = candidates.find((candidate) => abandoned.has(candidate));
      if (address) {
        // `target_unreachable` already exists in the skip vocabulary and in
        // GAP_REASONS (quality-score.ts:620) but had NO producer anywhere in the
        // codebase — a classification with nothing to classify. This is its
        // first emitter. `skipped` + a GAP reason is the established idiom for
        // "the analyzer ran and produced no coverage" (see no_scanner_templates,
        // REQ-SB-075), and it prices the gap at nuclei's own depth band rather
        // than letting a dead target read as a clean one.
        logger.error(
          { targetUrl, address, rulesEvaluated },
          'Nuclei: target abandoned as unresponsive — zero findings is vacuous',
        );
        return {
          scanner: 'nuclei',
          success: true,
          skipped: true,
          skipReason: 'target_unreachable',
          skipHint:
            `nuclei abandoned ${address} as unresponsive, so none of its ${rulesEvaluated ?? 'loaded'} `
            + 'templates reached the target. Confirm the application URL is running and reachable '
            + 'from the scanner container.',
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: run.stdout || run.stderr,
        };
      }
    }

    if (rulesEvaluated === 0) {
      // `no templates provided for scan` wearing a success exit code.
      return {
        scanner: 'nuclei',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: run.stdout || run.stderr,
        error:
          `nuclei loaded 0 templates from ${templateRoots.join(', ')} and therefore evaluated no `
          + 'rules against the target. Zero findings from zero rules is not a clean scan.',
      };
    }

    if (rulesEvaluated === null && parsed.records.length === 0) {
      // The banner is absent, so there is no evidence the scan was non-vacuous —
      // which is no better than N == 0 and is reported the same way. Guarded on
      // zero findings so a version that words the banner differently, but plainly
      // DID run, is not failed for a cosmetic mismatch.
      return {
        scanner: 'nuclei',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: run.stdout || run.stderr,
        error:
          'nuclei did not report "Templates loaded for current scan: N" on stderr, so the number '
          + 'of rules it evaluated is unknown and its zero findings cannot be shown to mean the '
          + `target is clean. stderr: ${scrubDiagnostic(run.stderr.trim(), 500)}`,
      };
    }

    for (const result of parsed.records) {
      const cweIds = result.info.classification?.['cwe-id'] || [];
      const cveIds = result.info.classification?.['cve-id'] || [];

      findings.push({
        ruleId: result['template-id'],
        severity: mapSeverity(result.info.severity),
        title: result.info.name,
        description: result.info.description || `Vulnerability detected: ${result.info.name}`,
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: redactUrlUserinfo(`Matched: ${result.matched}\nURL: ${result['matched-at']}`),
        cweId: cweIds[0] || null,
        owaspCategory: null,
        fixAvailable: (result.info.reference?.length || 0) > 0,
        fixDescription: result.info.reference?.join(', ') || null,
        metadata: {
          host: redactUrlUserinfo(result.host),
          matchedAt: redactUrlUserinfo(result['matched-at']),
          tags: result.info.tags,
          author: result.info.author,
          cveIds,
          extractedResults: result['extracted-results'],
        },
      });
    }

    if (hasAuth) {
      logger.info('Nuclei: auth config available but Nuclei runs template-based checks without session authentication');
    }

    logger.info(
      { findingsCount: findings.length, rulesEvaluated, templateRoots, toleratedLines: parsed.toleratedLines },
      'Nuclei scan completed',
    );

    return {
      scanner: 'nuclei',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: run.stdout,
      evidence: {
        checksPerformed: [
          'CVE template matching',
          'Misconfiguration detection',
          'Default credentials testing',
          'Exposure detection',
          'Technology fingerprinting',
        ],
        scanScope: `Template-based vulnerability scanning against ${targetUrl}`,
        // Every resolved root is NAMED, so a dropped one is visible in the report
        // rather than inferable only from a template count that moved.
        configuration:
          `Nuclei v3 JSONL, rate-limit 150, request timeout ${NUCLEI_REQUEST_TIMEOUT_S}s, retries ${NUCLEI_RETRIES}, no severity filter (all severities reported); `
          + `${full ? 'full template set (NUCLEI_FULL_TEMPLATES=1)' : `templates tagged ${NUCLEI_DEFAULT_EXCLUDED_TAGS} excluded (NUCLEI_FULL_TEMPLATES=1 runs them)`}; `
          + `${interactsh ? 'Interactsh out-of-band testing ON, using nuclei\'s public default server (NUCLEI_INTERACTSH=1)' : 'Interactsh out-of-band testing off (-ni; NUCLEI_INTERACTSH=1 turns it on)'}; `
          + `${scopeNote}; `
          + `${redirects ? 'http templates follow redirects as they ask (NUCLEI_REDIRECTS=1)' : 'redirects not followed (-dr; NUCLEI_REDIRECTS=1 lets templates follow them)'}; `
          + `template roots: ${templateRoots.join(', ')}`
          + (operatorNotice ? `; ${operatorNotice}` : ''),
        rulesEvaluated: rulesEvaluated ?? undefined,
        authenticationStatus: hasAuth ? 'auth-available-not-supported' : 'unauthenticated',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Nuclei scan failed');
    return {
      scanner: 'nuclei',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
