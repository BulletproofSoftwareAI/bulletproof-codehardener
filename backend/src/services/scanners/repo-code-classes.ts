/**
 * Every source file in this directory, declared in one place: what it may
 * start, and whether that runs (or loads) code that the scanned repository
 * controls.
 *
 * DEFAULT DENY, ENFORCED AT RUN TIME. Each entry lists, in `programs`, the
 * exact programs the file may start: literal names (looked up on the worker's
 * own PATH, every directory of which is root-owned in the image) or literal
 * absolute paths. Every process, worker thread and queue worker starts in ONE
 * place, spawn/chokepoint.ts, which the file calls with its own adapter id
 * (the file name without `.ts`) and which, on every call, refuses a program
 * this declaration does not list for that file, a shell or interpreter
 * outside a `gated` file, a relative path, a program under /scan-target or a
 * writable directory, a gated file's step without the opt-in, `shell: true`,
 * and the per-tool arguments that run a program (chokepoint.ts header).
 * Interpreters, package managers, build tools, test runners and
 * config-as-code tools (terraform, npm, pip, make, …) can therefore start
 * only from `gated` files with the opt-in, or as a `neutralised` file's
 * reviewed tool with its neutralisation in the arguments.
 * spawn/chokepoint.static.test.ts fails if any other file names a process or
 * evaluation primitive at all. These objects are deep-frozen.
 *
 *  - `gated`: the file runs repository code (a package manager's install
 *    scripts, a test suite, a build, a config file the tool loads as code).
 *    Every such step is behind repoCodeGate / repoCodeAllowed
 *    (CODEHARDENER_RUN_REPO_CODE=1, repo-code.ts), and each of its scanners is
 *    in REPO_CODE_SCANNERS.
 *  - `neutralised`: the file runs a tool that WOULD load repository code (a
 *    config naming modules to require(), a policy with network builtins, an
 *    `.npmrc`, an XSLT transform) but runs it so that it does not, in every
 *    mode or by default; `tools` are those programs, `how` says how, and
 *    `marks` are the identifiers of that neutralisation in the file's source.
 *  - `reviewed-safe`: the file reads the repository only as data (parses,
 *    pattern-matches, hashes) or never reads it (a URL or image scanner);
 *    `why` says what was checked. It starts only REVIEWED_SAFE_TOOLS.
 *  - `helper`: not a scanner; shared code. Same program rule as reviewed-safe.
 *
 * The rule sees what a file starts, not what a started tool does with its
 * input: that is the per-tool review in REVIEWED_SAFE_TOOLS and in each
 * entry's `why`/`how`. repo-code.test.ts runs every gated and neutralised
 * scanner without the opt-in; tests/repo-code-markers has an in-image marker
 * fixture per gated and neutralised scanner.
 */

/**
 * A start whose program is not a literal (zap's launcher, llm-agent's worker): the chokepoint checks its VALUE
 * on every call (the ZAP install under ZAP_TOOLS_DIR, the grep worker of this directory). Only a file with a
 * site may pass a non-literal program (repo-code-classes.test.ts, call sites).
 */
export interface ReviewedSite {
  /** What the site starts, as written (e.g. `UNRESOLVED: ${zap.home}/zap.sh`). */
  unresolved: string;
  /** The program it starts (must itself pass the program rule). */
  program: string;
  why: string;
}

/** An interpreter a reviewed-safe file may start, only on these scripts (the chokepoint checks the script by value). */
export interface ReviewedInterpreter {
  program: string;
  scripts: readonly string[];
  why: string;
}

interface Declared {
  /** Exactly the programs the file may start. */
  programs: readonly string[];
  sites?: readonly ReviewedSite[];
}

/** A file that runs repository code, every step behind the opt-in gate. */
export interface GatedFile extends Declared {
  kind: 'gated';
  /** Its SCANNER_MAP names: each is a REPO_CODE_SCANNERS key. */
  scanners: readonly string[];
  /** A leg of the scanner that runs without the opt-in, neutralised (checkov's and pa11y's default runs); the chokepoint checks its arguments. */
  alsoNeutralised?: { programs: readonly string[]; how: string; marks: readonly string[] };
  /** A leg that runs ONLY with the opt-in, and then still neutralised (libyear's npm leg); the chokepoint refuses it without the opt-in and checks its arguments with it. */
  optInNeutralised?: { programs: readonly string[]; how: string; marks: readonly string[] };
  /**
   * Report files the adapter reads INSIDE the scan target after a step. Repository code runs in the
   * repo-runner on a copy of the target (docs/security/repo-code-isolation.md), so nothing it writes
   * there reaches the scanner's target except these paths: each is deleted in the runner before every
   * step of the adapter (a report committed to the repository cannot answer for a tool that did not
   * run) and brought back after it, as a regular file within the size limits.
   */
  targetOutputs?: readonly string[];
}

/** A file whose tool would load repository code, run so that it does not. */
export interface NeutralisedFile extends Declared {
  kind: 'neutralised';
  scanners: readonly string[];
  /** The neutralised programs (each also in `programs`). */
  tools: readonly string[];
  /** What keeps the repository's code out (and when). */
  how: string;
  /** Identifiers of the neutralisation that the file's source must contain. */
  marks: readonly string[];
}

/** A scanner that reads the repository only as data, or not at all. */
export interface ReviewedSafeFile extends Declared {
  kind: 'reviewed-safe';
  scanners: readonly string[];
  why: string;
  interpreters?: readonly ReviewedInterpreter[];
}

/** Shared code, not a scanner. */
export interface HelperFile extends Declared {
  kind: 'helper';
  why: string;
}

export type ScannerFileClass = GatedFile | NeutralisedFile | ReviewedSafeFile | HelperFile;

/** Freeze `o` and everything in it. */
function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o as Record<string, unknown>)) deepFreeze(v);
  }
  return o;
}

/** A gated adapter that runs commands through the shell (execShell) declares '/bin/sh'; the chokepoint refuses it without the opt-in. */
const gated = (scanners: string[], programs: string[]): GatedFile => ({ kind: 'gated', scanners, programs });
/** `tools`: the neutralised programs; `others`: the reviewed-safe programs the file also starts. */
const neutralised = (scanners: string[], tools: string[], how: string, marks: string[], others: string[] = []): NeutralisedFile =>
  ({ kind: 'neutralised', scanners, tools, programs: [...tools, ...others], how, marks });
const safe = (scanners: string[], why: string, programs: string[] = []): ReviewedSafeFile => ({ kind: 'reviewed-safe', scanners, why, programs });
const helper = (why: string, programs: string[] = []): HelperFile => ({ kind: 'helper', why, programs });

/** Not registered in SCANNER_MAP (no scan can reach it); still declared. */
const UNREGISTERED: string[] = [];

/**
 * Programs that do not execute repository content, each with the reason. A
 * reviewed-safe or helper file may start only these (and a neutralised file
 * these plus its `tools`). `onlyIn` limits a tool to the files named.
 * repo-code-classes.test.ts fails if an interpreter, package manager, build
 * tool, test runner, shell or config-as-code tool is ever added here.
 */
export const REVIEWED_SAFE_TOOLS: Readonly<Record<string, { why: string; onlyIn?: readonly string[] }>> = deepFreeze({
  // coreutils / findutils: read files and print; nothing they read is run.
  cat: { why: 'prints a file' },
  find: { why: 'lists paths; the chokepoint refuses -exec, -execdir, -ok, -okdir, -delete and -fprint*' },
  head: { why: 'prints the first lines of its input' },
  mkdir: { why: 'creates a directory' },
  tee: { why: 'copies its input to a file' },
  timeout: { why: 'runs the program after it with a time limit; that program is checked as a program of its own' },
  wc: { why: 'counts lines' },
  which: { why: 'looks a name up on PATH' },
  tar: { why: 'extracts a `git archive` export into a private directory; it writes files, it runs none (the chokepoint refuses -I, -F, --use-compress-program, --to-command, --checkpoint-action, --info-script)', onlyIn: ['scorecard.ts'] },
  curl: { why: 'requests ZAP\'s local API (127.0.0.1); it sends and prints, it runs nothing (the chokepoint refuses -K/--config and any URL but 127.0.0.1/localhost)', onlyIn: ['zap.ts'] },
  git: { why: 'the chokepoint refuses a -c / GIT_CONFIG_* key that runs a program or loads a configuration (hooksPath, fsmonitor, sshCommand, *.helper, alias.*, filter.*, diff.external, core.pager, ...), --upload-pack, --template and --config, and appends core.hooksPath=/dev/null, core.fsmonitor= and protocol.ext.allow=never LAST, so no hook, fsmonitor or helper command of the repository runs', onlyIn: ['scan-target.ts', 'scorecard.ts', 'tracked-files.ts', 'repository.service.ts'] },
  docker: { why: 'starts the per-scan scanner images (SCANNER_IMAGES only) with the source mounted read-only, --rm --init --cap-drop ALL --security-opt no-new-privileges:true --pids-limit; info/ps/inspect/kill only for ch-scan- containers (chokepoint docker rule)', onlyIn: ['container-isolation.ts'] },
  // scanners whose input is data to them
  actionlint: { why: 'parses workflow YAML; shellcheck and pyflakes, which it would start on run: blocks, are not in the image' },
  allure: { why: 'renders allure-results JSON into a report' },
  axe: { why: 'drives a browser against the target URL; reads nothing from the repository' },
  bandit: { why: 'parses Python into ASTs; never imports what it parses' },
  'cargo-audit': { why: 'reads Cargo.lock and .cargo/audit.toml as data; it is not cargo and builds nothing' },
  cosign: { why: 'verifies an image signature' },
  dalfox: { why: 'sends requests to the target URL' },
  dockle: { why: 'inspects an image\'s layers and config' },
  'dotenv-linter': { why: 'lints dotenv files as text' },
  ffuf: { why: 'sends requests to the target URL with the image\'s wordlist' },
  gitleaks: { why: 'regex-matches files and git objects; it runs no git hook or filter' },
  gosec: { why: 'type-checks Go packages with GOTOOLCHAIN=local; cgo preambles are compiled under Go\'s cgo flag allow-list, nothing the repository wrote is run' },
  grype: { why: 'matches package manifests and image layers against its database' },
  hadolint: { why: 'parses Dockerfiles' },
  'kube-linter': { why: 'parses manifests and renders Helm templates (text templating, no code)' },
  kubeconform: { why: 'validates manifests against JSON schemas' },
  lychee: { why: 'extracts links from documents and requests them (the hosts the documents name: README egress section)' },
  nuclei: { why: 'sends the image\'s pinned templates to the target URL; operator template roots are off by default' },
  pmd: { why: 'parses Java source with its own or the operator\'s rulesets; no auxiliary classpath from the repository' },
  ruff: { why: 'parses Python; it has no plugins' },
  scancode: { why: 'matches license and copyright texts' },
  schemathesis: { why: 'reads the API spec as data and sends requests to the target URL; started from the worker\'s cwd, so no repository schemathesis.toml (hooks) is read' },
  scorecard: { why: 'analyses a `git archive` export of HEAD' },
  semgrep: { why: 'pattern-matches source with the registry\'s and the operator\'s rules (opengrep)' },
  socket: { why: 'uploads manifests to socket.dev, only with SOCKET_API_KEY' },
  sqlmap: { why: 'sends requests to the target URL' },
  syft: { why: 'catalogues packages from manifests and binaries as data' },
  trivy: { why: 'matches manifests, lockfiles and IaC against its database and built-in checks' },
  typos: { why: 'spell-checks text' },
  'zap.sh': { why: 'ZAP\'s own launcher from the root-owned ZAP install (resolveZapHome); scans the target URL', onlyIn: ['zap.ts'] },
});

export const SCANNER_FILE_CLASSES: Readonly<Record<string, ScannerFileClass>> = deepFreeze({
  // ── gated: repository code, only with CODEHARDENER_RUN_REPO_CODE=1 ─────────
  'aflpp.ts': gated(['aflpp'], ['/bin/sh', 'afl-fuzz', 'cmake', 'find', 'head', 'make', 'mkdir', 'timeout', 'which']),
  'artillery.ts': gated(['artillery'], ['artillery']),
  'backstop.ts': { ...gated(['backstop'], ['/bin/sh', 'backstop']), targetOutputs: ['/scan-target/backstop_data/json_report/jsonReport.json'] },
  'c8.ts': gated(['c8'], ['/bin/sh', 'npx']),
  'cdxgen.ts': gated(['cdxgen'], ['/bin/sh', 'cdxgen']),
  'checkov.ts': {
    ...gated(['checkov'], ['checkov']),
    alsoNeutralised: {
      programs: ['checkov'],
      how: 'without a repository .checkov.yaml/.checkov.yml (which can load Python checks from the repository: external-checks-dir) checkov runs by default with its own checks: the chokepoint refuses it when the scanned directory holds either file, refuses --external-checks-dir/--external-checks-git and a --config-file in the target, and requires --skip-download',
      marks: ['CHECKOV_OFFLINE_FLAG', "'/configs/.checkov.yaml'"],
    },
  },
  'conftest.ts': gated(['conftest'], ['/bin/sh', 'conftest', 'find', 'grep', 'head']),
  'fast-check.ts': gated(['fast-check'], ['/bin/sh', 'npx']),
  'hypothesis.ts': gated(['hypothesis'], ['/bin/sh', 'python3']),
  'jest.ts': gated(['jest'], ['/bin/sh', 'npm', 'npx']),
  'knip.ts': gated(['knip'], ['/bin/sh', 'npm', 'npx']),
  'libyear.ts': {
    ...gated(['libyear'], ['npm']),
    optInNeutralised: {
      programs: ['npm'],
      how: 'only with CODEHARDENER_RUN_REPO_CODE=1 (off by default since FU21): npm runs in a private directory holding only a package.json the adapter writes from the registry dependencies (never a repository lockfile), with two empty private config files (user and global: npm refuses one file for both), --ignore-scripts and --git=/bin/false, so no repository .npmrc (git=, registry) is read and no script or git dependency runs',
      marks: ['npmLeg(', 'libyearNpmFlags(', "'--git=/bin/false'", 'LIBYEAR_NPM_LOCKFILES'],
    },
  },
  'license-finder.ts': gated(['license-finder'], ['/bin/sh', 'license_finder']),
  'locust.ts': gated(['locust'], ['locust']),
  'mutmut.ts': gated(['mutmut'], ['/bin/sh', 'mutmut']),
  'newman.ts': gated(['newman'], ['find', 'newman']),
  'pa11y.ts': {
    ...gated(['pa11y'], ['pa11y', 'pa11y-ci']),
    alsoNeutralised: {
      programs: ['pa11y'],
      how: 'the single-URL branch (no repository .pa11yci) runs by default: pa11y on the target URL with a private --config the adapter writes outside the target and the built-in json reporter; the chokepoint refuses any other --config, a --reporter other than json, any --runner, and a cwd in the target. pa11y-ci (the .pa11yci branch, whose runners and reporters are loaded with require()) needs the opt-in',
      marks: ["'--reporter', 'json'", "'--config', configPath"],
    },
  },
  'phpstan.ts': gated(['phpstan'], ['/bin/sh', 'phpstan']),
  'pitest.ts': { ...gated(['pitest'], ['/bin/sh', './gradlew', 'mvn']), targetOutputs: ['/scan-target/target/pit-reports/mutations.xml', '/scan-target/build/reports/pitest/mutations.xml'] },
  'playwright.ts': gated(['playwright'], ['/bin/sh', '/opt/scanner-tools/node_modules/.bin/playwright', 'cat', 'find', 'node', 'tee']),
  'pytest.ts': gated(['pytest'], ['/bin/sh', 'python3']),
  'restler.ts': gated(['restler'], ['/bin/sh', 'cat', 'find', 'mkdir', 'python3']),
  'stryker.ts': { ...gated(['stryker'], ['/bin/sh', 'npm', 'npx']), targetOutputs: ['/scan-target/reports/mutation/mutation.json'] },

  // ── neutralised: the tool would load repository code; it is run so it does not ──
  'jscpd.ts': neutralised(['jscpd'], ['jscpd'],
    'always: runs from a private directory with an empty private --config and the target as an absolute path, so .jscpd.json / package.json `jscpd` (store, reporters, listeners -> require()) are never read',
    ['jscpdPrivateDir(', 'JSCPD_PRIVATE_CONFIG']),
  'opa.ts': neutralised(['opa'], ['opa'],
    'always: opa check and opa test run with OPA\'s current capabilities and allow_net: [], so http.send and net.lookup_ip_addr refuse every host; without that file no policy is evaluated',
    ['opaOfflineCapabilities(', "'--capabilities', capabilities"], ['cat', 'find']),
  'eslint-security.ts': neutralised(['eslint-security', 'eslint'], ['node'],
    'always: ESLint\'s Node API with overrideConfigFile: true (no config file of the repository is looked up or loaded, so it cannot name a plugin); the image\'s own plugins',
    ['ESLINT_RUNNER', 'overrideConfigFile: true']),
  'oxlint.ts': neutralised(['oxlint'], ['oxlint'],
    'by default: a private empty -c config and --disable-nested-config, so a repository .oxlintrc.json (jsPlugins) is not loaded; the repository config only with the opt-in',
    ['--disable-nested-config', 'repoCodeAllowed()']),
  'vale.ts': neutralised(['vale'], ['vale'],
    'by default: the private default config and --no-global, so a repository .vale.ini (Transform -> xsltproc XSLT, StylesPath scripts) is not used; the repository config only with the opt-in',
    ["'--no-global'", 'repoCodeAllowed()'], ['find']),
  'poutine.ts': neutralised(['poutine'], ['poutine'],
    'always: a private empty --config from a private cwd, so a repository .poutine.yml cannot `include` Rego rules for poutine to evaluate; no release check',
    ['POUTINE_PRIVATE_CONFIG', "'--disable-version-check'"]),
  'spectral.ts': neutralised(['spectral'], ['spectral'],
    'always: the scanner\'s own ruleset (a repository ruleset can load JavaScript functions) and a $ref resolver that fetches nothing remote and reads only inside the target',
    ['SPECTRAL_RULESET', 'SPECTRAL_REF_RESOLVER']),
  'giskard.ts': neutralised(['giskard'], ['python3'],
    'always: python3 -I, so the repository (its cwd) is not on sys.path and no repository module is imported',
    ["'python3', ['-I', '-c'"]),

  // ── reviewed-safe: the repository is data to these, or not read at all ───
  'actionlint.ts': safe(['actionlint'], 'parses workflow YAML; .github/actionlint.yaml is data; shellcheck/pyflakes (which it would call) are not in the image', ['actionlint']),
  'axe-core.ts': safe(['axe-core'], 'DAST: a browser against the target URL; reads nothing from /scan-target', ['axe']),
  'bandit.ts': safe(['bandit'], 'parses Python ASTs; config only from /configs; a repository .bandit is data (skips/excludes)', ['bandit']),
  'cargo-audit.ts': safe(['cargo-audit'], 'reads Cargo.lock and .cargo/audit.toml as data; runs cargo-audit, not cargo', ['cargo-audit']),
  'cosign.ts': safe(['cosign'], 'verifies an image reference; reads nothing from /scan-target', ['cosign']),
  'dalfox.ts': safe(['dalfox'], 'DAST against the target URL; reads nothing from /scan-target', ['dalfox']),
  'deepeval.ts': safe(['deepeval'], 'reads source files and pattern-matches them in-process; runs no tool on them'),
  'dockle.ts': safe(['dockle'], 'scans an image reference; reads Dockerfiles as text', ['dockle', 'find']),
  'dotenv-linter.ts': safe(['dotenv-linter'], 'lints dotenv files as text', ['dotenv-linter', 'find']),
  'ffuf.ts': safe(['ffuf'], 'DAST against the target URL with the image\'s wordlist; reads nothing from /scan-target', ['ffuf']),
  'gitleaks.ts': safe(['gitleaks'], 'regex scan of files and git history of a fresh clone (no repository hook/config survives the re-clone); a repository .gitleaks.toml is data', ['find', 'gitleaks']),
  'gosec.ts': safe(['gosec'], 'type-checks Go packages (go list) with GOTOOLCHAIN=local; cgo preambles are compiled under Go\'s cgo flag allow-list, nothing the repository wrote is run', ['gosec']),
  'grype.ts': safe(['grype'], 'reads manifests/lockfiles and image layers as data; cwd is the worker\'s, so no repository .grype.yaml', ['grype']),
  'hadolint.ts': safe(['hadolint'], 'parses Dockerfiles; a repository .hadolint.yaml is data', ['find', 'hadolint']),
  'keploy.ts': safe(['keploy'], 'lists and reads files in-process; runs no tool on them', ['find']),
  'kube-linter.ts': safe(['kube-linter'], 'parses manifests and renders Helm templates (no code); a repository .kube-linter.yaml is data', ['kube-linter']),
  'kubeconform.ts': safe(['kubeconform'], 'validates manifests against JSON schemas', ['kubeconform']),
  'lychee.ts': safe(['lychee'], 'extracts links from docs and requests them (it contacts the hosts the docs link to, by design); runs nothing from the repository', ['lychee']),
  'llm-threatmodel.ts': safe(['llm-threatmodel'], 'reads files in-process and sends prompts; runs no tool on the repository'),
  'llm-vuln-scan.ts': safe(['llm-vuln-scan'], 'reads files in-process (path-confined tools) and sends prompts; runs no tool on the repository'),
  'nuclei.ts': safe(['nuclei'], 'DAST against the target URL with the image\'s templates (operator template roots are off by default); reads nothing from /scan-target', ['nuclei']),
  'opengrep.ts': safe(['opengrep', 'semgrep'], 'pattern rules baked into the image and from /configs; a repository .semgrepignore is data', ['find', 'semgrep']),
  'package-validator.ts': safe(['package-validator'], 'parses lockfiles in-process and queries registries by name'),
  'pact.ts': safe(['pact'], 'reads pact JSON files as data', ['cat', 'find']),
  'pmd.ts': safe(['pmd'], 'parses Java source with its rulesets from /configs or its own; no aux classpath from the repository', ['pmd']),
  'ruff.ts': safe(['ruff'], 'parses Python; a repository pyproject.toml/ruff.toml is data (ruff has no plugins)', ['ruff']),
  'scancode.ts': safe(['scancode'], 'reads files and matches license texts', ['scancode', 'which']),
  'schemathesis.ts': safe(['schemathesis'], 'reads the API spec as data and sends requests to the target URL; cwd is the worker\'s, so no repository schemathesis.toml (hooks)', ['schemathesis']),
  'scorecard.ts': safe(['scorecard'], 'analyses a `git archive` export of HEAD (GIT_SAFE_ARGS: no hooks, no fsmonitor)', ['git', 'scorecard', 'tar']),
  'selenium-gen.ts': safe(['selenium-gen'], 'analyses source in-process and writes test text; runs nothing'),
  'socket.ts': safe(['socket'], 'uploads manifests to socket.dev (only with SOCKET_API_KEY); cwd is the worker\'s, so no repository socket.json (autoManifest) is read', ['socket']),
  'sqlmap.ts': safe(['sqlmap'], 'DAST against the target URL; reads nothing from /scan-target', ['sqlmap']),
  'syft.ts': safe(['syft'], 'reads manifests and binaries as data; cwd is the worker\'s, so no repository .syft.yaml', ['syft']),
  'threatmodel.ts': safe(['threatmodel'], 'reads source files in-process'),
  'toxiproxy.ts': safe(['toxiproxy'], 'reads compose/chaos config files as text', ['cat', 'find']),
  'trivy.ts': safe(['trivy'], 'reads manifests, lockfiles and IaC as data with its own built-in checks; cwd is the worker\'s, so no repository trivy.yaml', ['trivy']),
  'typos.ts': safe(['typos'], 'spell-checks text; a repository _typos.toml is data', ['typos']),
  'zap.ts': {
    ...safe(['zap'], 'DAST against the target URL; reads nothing from /scan-target', ['curl', 'python3', 'timeout', 'zap.sh']),
    sites: [{ unresolved: 'UNRESOLVED: ${zap.home}/zap.sh', program: 'zap.sh', why: 'zap.home is the ZAP install resolveZapHome() picks under ZAP_TOOLS_DIR (root-owned /app/tools)' }],
    interpreters: [{
      program: 'python3',
      scripts: ['${zap.home}/zap-api-scan.py', '${zap.home}/zap-full-scan.py', '${zap.home}/zap-baseline.py'],
      why: "ZAP's own packaged scan scripts from the root-owned ZAP install; a script's directory, not the cwd, is its sys.path[0]; the target is a URL",
    }],
  },
  // Adapters not registered in SCANNER_MAP (no scan reaches them).
  'allure.ts': safe(UNREGISTERED, 'unregistered; reads allure-results JSON as data', ['allure', 'find']),
  'falco.ts': safe(UNREGISTERED, 'unregistered; reads Falco rule YAML as text', ['cat', 'find']),
  'flyway.ts': safe(UNREGISTERED, 'unregistered; reads SQL migrations as text', ['cat', 'find']),
  'gatling.ts': safe(UNREGISTERED, 'unregistered; reads Gatling results as text', ['cat', 'find']),
  'in-toto.ts': safe(UNREGISTERED, 'unregistered; reads in-toto layout/link JSON as text', ['cat', 'find']),
  'wiremock.ts': safe(UNREGISTERED, 'unregistered; reads WireMock mappings as text', ['cat', 'find']),

  // ── helpers ─────────────────────────────────────────────────────────────────
  'analysis-incomplete.ts': helper('result shaping'),
  'argv-exec.ts': helper('process runner (argv, kill, sweep)'),
  'claude-bridge-client.ts': helper('LLM bridge client'),
  'code-analysis.ts': helper('in-process code analysis'),
  'container-isolation.ts': helper('docker CLI for the per-scan container mode', ['docker']),
  'cross-scanner-dedup.ts': helper('finding de-duplication'),
  'cwe-owasp-map.ts': helper('CWE to OWASP map'),
  'no-report-reason.ts': helper('picks a test runner\'s own error lines out of its output, for the result of a run that wrote no report (jest, stryker); text only, starts nothing'),
  'npm-install.ts': helper('writes the shell text of `npm install` for a gated adapter\'s own repo-runner step (jest, stryker), with node-gyp pointed at the image\'s own Node headers, and turns a failed install into a result that quotes npm (starts nothing)'),
  'python-env.ts': helper('writes the shell text that installs a scanned project\'s declared Python dependencies into a virtual environment, for a gated adapter\'s own repo-runner step, and reads back what pip reported (starts nothing)'),
  'python-freshness.ts': helper('reads the versions a Python project pins in its own dependency files and asks pypi.org when each was released (in-process; installs and runs nothing)'),
  'dependency-manifests.ts': helper('names the dependency manifests and lockfiles in the file inventory (by file name; reads and runs nothing)'),
  'detect-context.ts': helper('project context detection (reads files)'),
  'exec-timeouts.ts': helper('timeout constants'),
  'extended-image.ts': helper('extended-image gate'),
  'file-walk.ts': helper('in-process file walk'),
  'finding-enrichment.ts': helper('finding enrichment'),
  'framework-suppressions.ts': helper('framework false-positive suppressions'),
  'language-detector.ts': helper('language detection (find)', ['find']),
  'llm-agent.ts': {
    ...helper('LLM agent loop: the grep worker thread (a literal name; the chokepoint resolves it to the worker of this directory)', ['llm-grep-worker']),
  },
  'left-out.ts': helper('result shaping: what a scan left out by default'),
  'tool-did-not-run.ts': helper('result shaping: a tool that could not start or printed no report is a failed result (starts nothing; the adapter calls execArgv)'),
  'llm-grep-worker.ts': helper('LLM grep tool worker'),
  'llm-patch.ts': helper('LLM patch stage'),
  'llm-quota-latch.ts': helper('LLM quota latch'),
  'llm-transport.ts': helper('AI transport selection (api-key | runner)'),
  'llm-triage.ts': helper('LLM triage stage'),
  'llm-verifier.ts': helper('LLM verifier stage'),
  'non-vacuity-gate.ts': helper('result non-vacuity gate'),
  'nuclei-scope-cli.ts': helper('nuclei scope CLI'),
  'nuclei-scope.ts': helper('nuclei egress scope'),
  'pipeline.ts': helper('scan pipeline (SCANNER_MAP)'),
  'reachability.ts': helper('reachability tagging'),
  'redact-secrets.ts': helper('secret redaction'),
  'remediation.ts': helper('remediation text'),
  'repo-code.ts': helper('the repository-code opt-in gate'),
  'repo-code-isolation.ts': helper('whether the repo-runner holds a session for the scan in progress (in-process; a TCP client, starts nothing)'),
  'repo-code-classes.ts': helper('this declaration'),
  'repo-code-scratch.ts': helper('the scratch paths each repository-code adapter created, which alone travel to and from the repo-runner (in-process; starts nothing)'),
  'report-files.ts': helper('private report directories'),
  'run-tool.ts': helper('tool runner'),
  'sanitize-model-text.ts': helper('model text sanitising'),
  'sast-rules.ts': helper('checks the baked semgrep rule set against its manifest (reads and hashes files; starts nothing)'),
  'scan-exclusions.ts': helper('scan exclusions'),
  'scan-target-files.ts': helper('file inventory (find)', ['find']),
  'scan-target-path.ts': helper('path confinement'),
  'scan-target.ts': helper('repository checkout (git with GIT_SAFE_ARGS)', ['git']),
  'scanner-registry.ts': helper('scanner metadata'),
  'scrub-diagnostic.ts': helper('diagnostic scrubbing (argv drop, URL userinfo, redaction; starts nothing)'),
  'smart-selection.ts': helper('scanner selection'),
  'target-health.ts': helper('target URL health probe'),
  'test-run-settings.ts': helper('a project\'s test-run settings (extras, pytest step limit) and their bounds (starts nothing)'),
  'tool-env.ts': helper('tool environment allow-list and run homes'),
  'trivy-license-lists.ts': helper('trivy\'s own license categories, and which a trivy config leaves unclassified (data; starts nothing)'),
  'tracked-files.ts': helper('the files git tracks in the target (`git ls-files` with GIT_SAFE_ARGS; read-only, runs no hook)', ['git']),
  'spawn/chokepoint.ts': helper('THE spawn chokepoint: the only file that references process and evaluation primitives'),
});

/** Files outside this directory that start something through the chokepoint (adapter id -> declaration). */
export const NON_SCANNER_SPAWNERS: Readonly<Record<string, { file: string; programs: readonly string[]; kind?: 'gated' | 'helper'; queue?: boolean; sandbox?: boolean; why: string }>> = deepFreeze({
  worker: { file: 'src/worker.ts', programs: ['bandit', 'gitleaks', 'gosec', 'grype', 'nuclei', 'semgrep', 'syft', 'trivy'], why: 'the start-up `<tool> --version` check (argv)' },
  'repository.service': { file: 'src/services/github/repository/repository.service.ts', programs: ['git'], why: 'the GitHub clone (git, the chokepoint\'s git rule)' },
  attestation: { file: 'src/services/assurance/attestation.ts', programs: ['cosign'], why: 'Sigstore sign-blob / verify-blob of the attestation (argv)' },
  'tests.controller': { file: 'src/controllers/tests.controller.ts', programs: ['npm', 'npx'], kind: 'gated', why: 'runs Code Hardener\'s OWN test suite (npm install, npx vitest) from a mounted checkout: code execution, so only with CODEHARDENER_RUN_REPO_CODE=1' },
  'repo-runner-agent': { file: 'src/repo-runner/repo-runner-agent.ts', programs: [], sandbox: true, why: 'the repo-runner container\'s agent: it starts the steps the scanner sends, each as an unprivileged session uid, through startSandboxed (which refuses unless the process is root, as only that container\'s agent is, and refuses uid 0 and any uid outside the session range)' },
  'scan.queue': { file: 'src/services/queue/scan.queue.ts', programs: [], queue: true, why: 'the scan queue\'s bullmq Worker (in-process processor)' },
  'webhook.queue': { file: 'src/services/queue/webhook.queue.ts', programs: [], queue: true, why: 'the webhook queue\'s bullmq Worker (in-process processor)' },
});

/** The scanner images container-isolation.ts may start, by scanner (the chokepoint's docker rule allows only these). */
export const SCANNER_IMAGES: Readonly<Record<string, string>> = deepFreeze({
  // SAST
  opengrep: 'returntocorp/semgrep:latest',
  bandit: 'codehardener/scanner-bandit:latest',
  gosec: 'securego/gosec:latest',
  'eslint-security': 'codehardener/scanner-eslint:latest',
  pmd: 'codehardener/scanner-pmd:latest',
  // DAST
  nuclei: 'projectdiscovery/nuclei:latest',
  zap: 'zaproxy/zap-stable:latest',
  // SCA
  trivy: 'aquasec/trivy:latest',
  grype: 'anchore/grype:latest',
  // Secrets
  gitleaks: 'zricethezav/gitleaks:latest',
  // IaC
  checkov: 'bridgecrew/checkov:latest',
  // Supply Chain
  syft: 'anchore/syft:latest',
  cosign: 'gcr.io/projectsigstore/cosign:latest',
});
export const DOCKER_REVIEWED_IMAGES: readonly string[] = deepFreeze(Object.values(SCANNER_IMAGES));
