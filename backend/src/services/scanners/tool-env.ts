/**
 * The environment and the home directory every external tool runs with.
 *
 * ── Why ─────────────────────────────────────────────────────────────────────
 * Tools read configuration from their home directory on their own: nuclei reads
 * `~/.config/nuclei/config.yaml` (or `$XDG_CONFIG_HOME/nuclei/config.yaml`) on
 * every run, even when given `-config <file>`, and its `include-templates:`,
 * `workflows:` and `proxy:` keys brought back excluded templates or sent the
 * whole scan through another host. The worker's home lived as long as the
 * container and was writable by the same user that runs a scanned repository's
 * code (an npm `postinstall` run by the jest adapter planted that file, and the
 * next default nuclei scan followed it). And tools inherited the worker's whole
 * environment: database URLs, API keys, and variables tools act on by
 * themselves (`PDCP_API_KEY` + `ENABLE_CLOUD_UPLOAD` made nuclei upload results).
 *
 * ── What every tool gets now ────────────────────────────────────────────────
 *  - A fresh home per run (`createRunHome`): HOME, XDG_CONFIG_HOME,
 *    XDG_CACHE_HOME, XDG_DATA_HOME, XDG_STATE_HOME and TMPDIR point into a new
 *    0700 directory, created before the spawn and deleted after the run. Nothing a
 *    run writes there is seen by a later run. A tool that needs data baked into
 *    the image gets it as a symlink to a read-only location (`links`).
 *  - An allow-listed environment (`toolEnv`): PATH, LANG, LC_*, TZ, the
 *    image's own tool settings (TOOL_ENV_NAMES), the per-run home, the run tag,
 *    and the variables the caller names for that tool (`explicit`). Proxy
 *    variables pass only when the operator sets CODEHARDENER_TOOL_PROXY=1.
 *    Nothing else from the worker's environment reaches a tool. A name in
 *    `explicit` is dropped when it is a worker secret (WORKER_SECRET_*), looks
 *    like a token, secret, key or password, or changes how a runtime loads code
 *    (TOOL_DENY_PATTERNS), or is a proxy variable without the proxy opt-in.
 */
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { startTool, realFsSync, type ToolChild, type ToolStartOptions } from './spawn/chokepoint.js';

// The real filesystem, looked up past any module mock (spawn/chokepoint.ts): a
// run's home is real directories that the spawned tool uses, also when a test
// stubs `fs` for the adapter around it.
const { mkdirSync, mkdtempSync, rmSync, symlinkSync } = realFsSync;

/** Variables a tool gets from the worker's environment when they are set (exact names). */
export const TOOL_ENV_NAMES: readonly string[] = [
  'PATH', 'LANG', 'LANGUAGE', 'TZ',
  // Set by the scanner image (Dockerfile.scanner ENV) for the tools in it.
  'NODE_ENV', 'NODE_PATH', 'NODE_VERSION', 'YARN_VERSION', 'GOTOOLCHAIN',
  'PLAYWRIGHT_BROWSERS_PATH', 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD',
  'PUPPETEER_SKIP_DOWNLOAD', 'PUPPETEER_SKIP_CHROMIUM_DOWNLOAD', 'PUPPETEER_EXECUTABLE_PATH',
  'CHROMIUM_PATH', 'CHROMEDRIVER_PATH', 'CHROMEDRIVER_SKIP_DOWNLOAD',
];

/**
 * Extra names to pass, for tests only: a test's fake tool reads its settings
 * from variables the test sets. Code, not configuration: nothing outside a
 * test adds to it.
 */
export const TOOL_ENV_TEST_PASS = new Set<string>();

/** Locale variables pass by prefix. */
const TOOL_ENV_PREFIXES: readonly string[] = ['LC_'];

/** Proxy variables: passed only with TOOL_PROXY_OPT_IN=1 (exactly `1`). */
export const TOOL_PROXY_NAMES: readonly string[] = [
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY',
  'http_proxy', 'https_proxy', 'no_proxy', 'all_proxy',
];
export const TOOL_PROXY_OPT_IN = 'CODEHARDENER_TOOL_PROXY';

/**
 * The worker's own secrets and service settings (`config/env.ts`, the compose
 * files), and variables that make a tool contact a third party by itself. Never
 * passed to a tool, even when a caller names one in `explicit`.
 */
export const WORKER_SECRET_NAMES: readonly string[] = [
  'DATABASE_URL', 'JWT_SECRET', 'INTERNAL_API_KEY', 'ENCRYPTION_KEY',
  'GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'GITHUB_TOKEN_ENCRYPTION_KEY',
  'DEFECTDOJO_API_KEY', 'SIGNING_KEYS_DIR',
];
export const WORKER_SECRET_PREFIXES: readonly string[] = [
  'DB_', 'POSTGRES_', 'REDIS_', 'JWT_', 'STRIPE_', 'N8N_', 'DD_',
  'ANTHROPIC_', 'CLAUDE_', 'PDCP_', 'ENABLE_CLOUD_UPLOAD',
];

export function isWorkerSecret(name: string): boolean {
  return WORKER_SECRET_NAMES.includes(name) || WORKER_SECRET_PREFIXES.some((p) => name.startsWith(p));
}

/**
 * Names a tool never gets, even when an adapter names one in `explicit`: tokens,
 * secrets, keys and passwords of any service (`*_TOKEN`, `*_SECRET*`, `*_KEY`,
 * `*_PASSWORD`, and the `AWS_`, `GH_`, `GITHUB_` and `NPM_` families), and the
 * variables that change how a runtime loads code (`NODE_OPTIONS`, `LD_*`,
 * `DYLD_*`). This sits on top of the worker-secret list: an adapter that hands a
 * repository's install step `GITHUB_TOKEN` hands it to the repository's code.
 */
export const TOOL_DENY_PATTERNS: readonly RegExp[] = [
  /_TOKEN$/, /_SECRET/, /_KEY$/, /_PASSWORD$/,
  /^AWS_/, /^GH_/, /^GITHUB_/, /^NPM_/,
  /^NODE_OPTIONS$/, /^LD_/, /^DYLD_/,
];

/**
 * A third-party tool's own API credential: the one exception to the deny
 * patterns, passed when its adapter names it. Only for tools that run no code
 * from the scanned repository; no adapter in REPO_CODE_SCANNERS (repo-code.ts)
 * may name one, and repo-code.test.ts checks that.
 */
export const TOOL_CREDENTIAL_NAMES: readonly string[] = ['SOCKET_API_KEY'];

/** True when `name` may not reach a tool even when an adapter names it in `explicit`. */
export function isDeniedToolVar(name: string): boolean {
  if (isWorkerSecret(name)) return true;
  if (TOOL_PROXY_NAMES.includes(name)) return process.env[TOOL_PROXY_OPT_IN] !== '1';
  if (TOOL_CREDENTIAL_NAMES.includes(name)) return false;
  return TOOL_DENY_PATTERNS.some((re) => re.test(name));
}

/** The variables that point a tool at its per-run home. */
export const RUN_HOME_VARS: readonly string[] = [
  'HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'TMPDIR',
];

/** Where per-run homes are created (an object so tests can point it elsewhere). */
export const RUN_HOME_BASE = { dir: '' };

export interface RunHome {
  /** The home directory itself. */
  root: string;
  /** HOME, the four XDG_* variables and TMPDIR, pointing into `root`. */
  env: Record<string, string>;
  /** Delete the directory and everything in it. Safe to call twice. */
  cleanup(): void;
}

/**
 * A new, empty home for one run: `<tmp>/ch-home-XXXXXX` (mode 0700) with
 * `.config`, `.cache`, `.local/share`, `.local/state` and `tmp`. `links` maps a path
 * inside the home (e.g. `.cache/trivy/db`) to a read-only location in the
 * image; each becomes a symlink, so a tool finds its baked data where it looks
 * for it, and cannot change it.
 */
export function createRunHome(links: Record<string, string> = {}): RunHome {
  const root = mkdtempSync(join(RUN_HOME_BASE.dir || tmpdir(), 'ch-home-'));
  const env: Record<string, string> = {
    HOME: root,
    XDG_CONFIG_HOME: join(root, '.config'),
    XDG_CACHE_HOME: join(root, '.cache'),
    XDG_DATA_HOME: join(root, '.local', 'share'),
    XDG_STATE_HOME: join(root, '.local', 'state'),
    TMPDIR: join(root, 'tmp'),
  };
  let removed = false;
  const cleanup = () => {
    if (removed) return;
    removed = true;
    try { rmSync(root, { recursive: true, force: true }); } catch { /* best effort */ }
  };
  try {
    for (const k of ['XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'TMPDIR']) {
      mkdirSync(env[k], { recursive: true, mode: 0o700 });
    }
    for (const [rel, target] of Object.entries(links)) {
      const at = join(root, rel);
      if (!at.startsWith(`${root}/`)) throw new Error(`run home link outside the home: ${rel}`);
      mkdirSync(dirname(at), { recursive: true, mode: 0o700 });
      symlinkSync(target, at);
    }
  } catch (e) {
    cleanup();
    throw e;
  }
  return { root, env, cleanup };
}

/**
 * The environment for one tool run: the allow-listed variables from the
 * worker's environment, then `explicit` (minus `isDeniedToolVar` names), then the run
 * home and `extra` (the run tag), which a caller cannot override.
 */
export function toolEnv(
  explicit: NodeJS.ProcessEnv | undefined,
  home: Record<string, string>,
  extra: Record<string, string> = {},
): Record<string, string> {
  const env: Record<string, string> = {};
  const src = process.env;
  for (const k of [...TOOL_ENV_NAMES, ...TOOL_ENV_TEST_PASS]) {
    const v = src[k];
    if (v !== undefined) env[k] = v;
  }
  for (const [k, v] of Object.entries(src)) {
    if (v !== undefined && TOOL_ENV_PREFIXES.some((p) => k.startsWith(p))) env[k] = v;
  }
  if (src[TOOL_PROXY_OPT_IN] === '1') {
    for (const k of TOOL_PROXY_NAMES) {
      const v = src[k];
      if (v !== undefined) env[k] = v;
    }
  }
  for (const [k, v] of Object.entries(explicit ?? {})) {
    if (v === undefined || isDeniedToolVar(k) || RUN_HOME_VARS.includes(k)) continue;
    env[k] = v;
  }
  return { ...env, ...home, ...extra };
}

/**
 * A synchronous run's environment and home (for `execFileSync`): `fn` gets the
 * environment; the home is deleted when it returns or throws.
 */
export function withToolEnvSync<T>(explicit: NodeJS.ProcessEnv | undefined, fn: (env: Record<string, string>) => T): T {
  const home = createRunHome();
  try {
    return fn(toolEnv(explicit, home.env));
  } finally {
    home.cleanup();
  }
}

/** `withToolEnvSync` for an asynchronous run: the home is deleted when `fn` settles. */
export async function withToolEnv<T>(explicit: NodeJS.ProcessEnv | undefined, fn: (env: Record<string, string>) => Promise<T>): Promise<T> {
  const home = createRunHome();
  try {
    return await fn(toolEnv(explicit, home.env));
  } finally {
    home.cleanup();
  }
}

/**
 * Start a long-running tool (a daemon) that the caller does not wait for, in a
 * run home of its own and the allow-listed environment. The home is deleted
 * when the process exits, or when it could not be started.
 */
export function spawnInRunHome(
  adapter: string,
  cmd: string,
  args: string[],
  opts: Omit<ToolStartOptions, 'env'> = {},
  explicit?: NodeJS.ProcessEnv,
): { child: ToolChild; home: RunHome } {
  const home = createRunHome();
  let child: ToolChild;
  try {
    child = startTool(adapter, cmd, args, { ...opts, env: toolEnv(explicit, home.env) });
  } catch (e) {
    home.cleanup();
    throw e;
  }
  child.on('error', () => home.cleanup());
  child.on('exit', () => home.cleanup());
  return { child, home };
}

/** The docker CLI's (and docker clients') own settings: passed, as explicit vars, to calls that talk to the daemon. */
export const DOCKER_CLI_ENV: readonly string[] = [
  'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY', 'DOCKER_API_VERSION',
];

/** The DOCKER_CLI_ENV variables the worker has, for a call's `env`. */
export function dockerCliVars(): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const k of DOCKER_CLI_ENV) {
    const v = process.env[k];
    if (v !== undefined) vars[k] = v;
  }
  return vars;
}

/** Read-only data baked into the scanner image, linked into a run's home or named by the tools that use it. */
export const BAKED = {
  /** trivy's vulnerability DB (`trivy image --download-db-only` at build time). */
  trivyDb: '/opt/codehardener-db/trivy/db',
  /** grype's vulnerability DB (scanner-extended only). */
  grypeDb: '/opt/codehardener-db/grype',
  /** semgrep's rules: a pinned GitLab sast-rules release (Dockerfile.scanner, scanner-rules/). */
  sastRules: '/opt/codehardener-rules',
} as const;
