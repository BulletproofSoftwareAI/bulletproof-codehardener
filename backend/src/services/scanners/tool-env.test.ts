/**
 * Every external tool runs with a fresh home and an allow-listed environment
 * (tool-env.ts). These tests run real processes through execArgv, execShell and
 * execFileNoThrow, with sentinel secrets set in this (the worker's) environment.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, statSync, writeFileSync, mkdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  createRunHome, toolEnv, withToolEnvSync, withToolEnv, isWorkerSecret, isDeniedToolVar, spawnInRunHome, RUN_HOME_BASE,
  TOOL_PROXY_OPT_IN, TOOL_ENV_TEST_PASS, TOOL_ENV_NAMES, TOOL_CREDENTIAL_NAMES, WORKER_SECRET_NAMES,
} from './tool-env.js';
import { execArgv, execShell, RUN_TAG_ENV } from './argv-exec.js';
import { execFileNoThrow } from '../../utils/execFileNoThrow.js';
import { startTool, startToolSync, takeRefusals, __testOnly } from './spawn/chokepoint.js';

const SENTINEL = 'sentinel-ch-toolenv-do-not-leak';
// Names the worker really has (config/env.ts, the compose files), and the
// variables that changed nuclei's behaviour in the independent check.
const SECRETS = [
  'DATABASE_URL', 'JWT_SECRET', 'INTERNAL_API_KEY', 'ENCRYPTION_KEY', 'GITHUB_CLIENT_SECRET',
  'GITHUB_TOKEN_ENCRYPTION_KEY', 'DEFECTDOJO_API_KEY', 'REDIS_URL', 'POSTGRES_PASSWORD', 'N8N_API_KEY',
  'ANTHROPIC_API_KEY', 'CLAUDE_BRIDGE_TOKEN', 'PDCP_API_KEY', 'ENABLE_CLOUD_UPLOAD', 'STRIPE_SECRET_KEY',
  // Not secrets, but a tool must not get the worker's: nuclei's template dir and the worker's own home.
  'NUCLEI_TEMPLATES_DIR', 'SOME_UNLISTED_VAR',
  // 0.2.2: the AI transport settings the scanner holds. None may reach a tool's own
  // environment. (This is the spawn-time half only: code running as the scanner's uid
  // can still read the worker's environment through /proc. SECURITY.md 8.3.)
  'CLAUDE_BRIDGE_URL', 'CLAUDE_BRIDGE_TOKEN_FILE', 'CLAUDE_BRIDGE_HMAC_KEY_FILE', 'CLAUDE_BRIDGE_HMAC_KEY',
  'CLAUDE_CODE_OAUTH_TOKEN', 'LLM_TRANSPORT',
];
const PROXIES = ['HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy'];

const saved: Record<string, string | undefined> = {};
const remember = (k: string) => { if (!(k in saved)) saved[k] = process.env[k]; };
let base: string;

beforeAll(() => {
  base = mkdtempSync(path.join(tmpdir(), 'ch-toolenv-test-'));
  RUN_HOME_BASE.dir = base;
  for (const k of [...SECRETS, ...PROXIES, TOOL_PROXY_OPT_IN, 'LC_ALL', 'LC_CTYPE', 'TZ', 'LANG', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME']) remember(k);
  for (const k of SECRETS) process.env[k] = SENTINEL;
  for (const k of PROXIES) process.env[k] = 'http://proxy.invalid:3128';
  delete process.env[TOOL_PROXY_OPT_IN];
  process.env.LC_CTYPE = 'C.UTF-8';
  process.env.TZ = 'UTC';
  process.env.LANG = 'C.UTF-8';
  // The worker's own XDG dirs: a tool must not get them.
  process.env.XDG_CONFIG_HOME = path.join(base, 'worker-config');
  process.env.XDG_CACHE_HOME = path.join(base, 'worker-cache');
});

afterAll(() => {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
  RUN_HOME_BASE.dir = '';
  rmSync(base, { recursive: true, force: true });
});

afterEach(() => { delete process.env[TOOL_PROXY_OPT_IN]; });

/** The environment a process started by `run` sees, as a map. */
const envOf = (stdout: string): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const entry of stdout.split('\0')) {
    const i = entry.indexOf('=');
    if (i > 0) out[entry.slice(0, i)] = entry.slice(i + 1);
  }
  return out;
};
const ENV0 = ['-0'];

const homesLeft = () => readdirSync(base).filter((n) => n.startsWith('ch-home-'));

describe('toolEnv: what a tool gets from the worker environment', () => {
  it('no worker secret, unlisted variable, or worker XDG dir; PATH, LANG, LC_*, TZ are kept', () => {
    const home = createRunHome();
    try {
      const env = toolEnv(undefined, home.env);
      for (const k of SECRETS) expect(env[k], k).toBeUndefined();
      for (const k of PROXIES) expect(env[k], k).toBeUndefined();
      expect(env.PATH).toBe(process.env.PATH);
      expect(env.LANG).toBe('C.UTF-8');
      expect(env.LC_CTYPE).toBe('C.UTF-8');
      expect(env.TZ).toBe('UTC');
      expect(env.HOME).toBe(home.root);
      expect(env.XDG_CONFIG_HOME).toBe(path.join(home.root, '.config'));
      expect(env.XDG_CACHE_HOME).toBe(path.join(home.root, '.cache'));
      expect(env.XDG_DATA_HOME).toBe(path.join(home.root, '.local', 'share'));
      expect(env.XDG_STATE_HOME).toBe(path.join(home.root, '.local', 'state'));
      expect(env.TMPDIR).toBe(path.join(home.root, 'tmp'));
      expect(Object.values(env)).not.toContain(SENTINEL);
    } finally { home.cleanup(); }
  });

  it('proxy variables pass only with the operator opt-in set to exactly 1', () => {
    const home = createRunHome();
    try {
      process.env[TOOL_PROXY_OPT_IN] = 'true';
      expect(toolEnv(undefined, home.env).HTTPS_PROXY).toBeUndefined();
      process.env[TOOL_PROXY_OPT_IN] = '1';
      const env = toolEnv(undefined, home.env);
      for (const k of PROXIES) expect(env[k], k).toBe('http://proxy.invalid:3128');
      // The opt-in itself is not passed on.
      expect(env[TOOL_PROXY_OPT_IN]).toBeUndefined();
    } finally { home.cleanup(); }
  });

  it('explicit per-tool variables are kept; a worker secret, a home variable or the run tag named there is not', () => {
    const home = createRunHome();
    try {
      const env = toolEnv(
        { SOCKET_API_KEY: 'per-tool', JWT_SECRET: 'x', PDCP_API_KEY: 'x', ENABLE_CLOUD_UPLOAD: 'true', HOME: '/root', XDG_CONFIG_HOME: '/planted', TMPDIR: '/tmp', [RUN_TAG_ENV]: 'forged' },
        home.env,
        { [RUN_TAG_ENV]: 'real' },
      );
      expect(env.SOCKET_API_KEY).toBe('per-tool');
      expect(env.JWT_SECRET).toBeUndefined();
      expect(env.PDCP_API_KEY).toBeUndefined();
      expect(env.ENABLE_CLOUD_UPLOAD).toBeUndefined();
      expect(env.HOME).toBe(home.root);
      expect(env.XDG_CONFIG_HOME).toBe(path.join(home.root, '.config'));
      expect(env.TMPDIR).toBe(path.join(home.root, 'tmp'));
      expect(env[RUN_TAG_ENV]).toBe('real');
    } finally { home.cleanup(); }
  });

  it('isWorkerSecret covers the exact names and the prefixes', () => {
    for (const k of ['DATABASE_URL', 'JWT_SECRET', 'JWT_REFRESH', 'DB_PASSWORD', 'POSTGRES_USER', 'REDIS_URL', 'N8N_API_KEY', 'DD_API_KEY', 'ANTHROPIC_API_KEY', 'CLAUDE_BRIDGE_URL', 'PDCP_API_KEY', 'PDCP_TEAM_ID', 'ENABLE_CLOUD_UPLOAD', 'STRIPE_SECRET_KEY', 'GITHUB_CLIENT_SECRET']) {
      expect(isWorkerSecret(k), k).toBe(true);
    }
    for (const k of ['PATH', 'SOCKET_API_KEY', 'AFL_SKIP_CPUFREQ', 'PUPPETEER_EXECUTABLE_PATH']) expect(isWorkerSecret(k), k).toBe(false);
  });

  it('every exact worker-secret name is on the list itself (not only caught by a pattern)', () => {
    for (const k of ['DATABASE_URL', 'JWT_SECRET', 'INTERNAL_API_KEY', 'ENCRYPTION_KEY', 'GITHUB_CLIENT_ID',
      'GITHUB_CLIENT_SECRET', 'GITHUB_TOKEN_ENCRYPTION_KEY', 'DEFECTDOJO_API_KEY', 'SIGNING_KEYS_DIR']) {
      expect(WORKER_SECRET_NAMES, k).toContain(k);
      expect(isWorkerSecret(k), k).toBe(true);
    }
  });

  it('NODE_* passes by exact name only: NODE_OPTIONS and other NODE_ variables of the worker never reach a tool', () => {
    for (const k of ['NODE_OPTIONS', 'NODE_DEBUG', 'NODE_EXTRA_CA_CERTS', 'NODE_REPL_EXTERNAL_MODULE']) { remember(k); process.env[k] = `${SENTINEL}-${k}`; }
    remember('NODE_PATH'); process.env.NODE_PATH = '/usr/lib/node_modules';
    const home = createRunHome();
    try {
      const env = toolEnv(undefined, home.env);
      for (const k of ['NODE_OPTIONS', 'NODE_DEBUG', 'NODE_EXTRA_CA_CERTS', 'NODE_REPL_EXTERNAL_MODULE']) expect(env[k], k).toBeUndefined();
      // The image's own NODE_* settings are listed by exact name, and pass.
      expect(env.NODE_PATH).toBe('/usr/lib/node_modules');
      expect(Object.keys(env).filter((k) => k.startsWith('NODE_')).every((k) => TOOL_ENV_NAMES.includes(k))).toBe(true);
    } finally { home.cleanup(); }
  });

  // Names an adapter could hand a tool in `explicit`: a token, secret, key or
  // password of any service, or a variable that changes how a runtime loads code.
  const DENIED_EXPLICIT = [
    'GITHUB_TOKEN', 'GH_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_PAT', 'AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID',
    'AWS_SESSION_TOKEN', 'AWS_PROFILE', 'NPM_TOKEN', 'NPM_CONFIG_USERCONFIG', 'SONAR_TOKEN', 'OPENAI_API_KEY',
    'GOOGLE_CLIENT_SECRET', 'MY_SECRET_THING', 'SMTP_PASSWORD', 'SLACK_BOT_TOKEN', 'INTERNAL_API_KEY',
    'NODE_OPTIONS', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'DYLD_INSERT_LIBRARIES',
  ];

  it('an explicit token/secret/key/password, NODE_OPTIONS, LD_* or DYLD_* is dropped even when an adapter names it', () => {
    const home = createRunHome();
    try {
      const explicit = Object.fromEntries(DENIED_EXPLICIT.map((k) => [k, `${SENTINEL}-${k}`]));
      const env = toolEnv(explicit, home.env);
      for (const k of DENIED_EXPLICIT) {
        expect(env[k], k).toBeUndefined();
        expect(isDeniedToolVar(k), k).toBe(true);
      }
      expect(Object.values(env).some((v) => v.startsWith(SENTINEL))).toBe(false);
    } finally { home.cleanup(); }
  });

  it('an explicit proxy variable passes only with the proxy opt-in', () => {
    const home = createRunHome();
    try {
      remember(TOOL_PROXY_OPT_IN);
      delete process.env[TOOL_PROXY_OPT_IN];
      const named = { HTTPS_PROXY: 'http://named.invalid:3128', http_proxy: 'http://named.invalid:3128', ALL_PROXY: 'socks5://named.invalid:1080' };
      let env = toolEnv(named, home.env);
      for (const k of Object.keys(named)) expect(env[k], k).toBeUndefined();
      process.env[TOOL_PROXY_OPT_IN] = '1';
      env = toolEnv(named, home.env);
      for (const [k, v] of Object.entries(named)) expect(env[k], k).toBe(v);
    } finally {
      delete process.env[TOOL_PROXY_OPT_IN];
      home.cleanup();
    }
  });

  it('the settings tools need still pass when named: git auth via GIT_CONFIG_*, LC_ALL, SOCKET_API_KEY, tool switches', () => {
    const home = createRunHome();
    try {
      const keep = {
        GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '/bin/true', GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'http.https://example.com/.extraHeader', GIT_CONFIG_VALUE_0: 'Authorization: Basic eA==',
        LC_ALL: 'C', SOCKET_API_KEY: 'per-tool', SEMGREP_ENABLE_VERSION_CHECK: '0', AFL_SKIP_CPUFREQ: '1',
        GRYPE_DB_AUTO_UPDATE: 'false', DOCKER_HOST: 'unix:///var/run/docker.sock',
      };
      const env = toolEnv(keep, home.env);
      for (const [k, v] of Object.entries(keep)) expect(env[k], k).toBe(v);
      for (const k of Object.keys(keep)) expect(isDeniedToolVar(k), k).toBe(false);
    } finally { home.cleanup(); }
  });

  it('the third-party credential exception never covers a worker secret', () => {
    for (const k of TOOL_CREDENTIAL_NAMES) expect(isWorkerSecret(k), k).toBe(false);
    expect(TOOL_CREDENTIAL_NAMES).toEqual(['SOCKET_API_KEY']);
  });

  it('test pass-through names are passed only while a test lists them', () => {
    process.env.FAKE_TOOLENV_PROBE = 'v';
    const home = createRunHome();
    try {
      expect(toolEnv(undefined, home.env).FAKE_TOOLENV_PROBE).toBeUndefined();
      TOOL_ENV_TEST_PASS.add('FAKE_TOOLENV_PROBE');
      expect(toolEnv(undefined, home.env).FAKE_TOOLENV_PROBE).toBe('v');
    } finally {
      TOOL_ENV_TEST_PASS.delete('FAKE_TOOLENV_PROBE');
      delete process.env.FAKE_TOOLENV_PROBE;
      home.cleanup();
    }
  });
});

describe('createRunHome', () => {
  it('creates a 0700 home with the XDG dirs and tmp, links baked data read-only, and removes it all', () => {
    const baked = path.join(base, 'baked-db');
    mkdirSync(baked);
    writeFileSync(path.join(baked, 'db.bin'), 'baked');
    const home = createRunHome({ '.cache/trivy/db': baked });
    expect(statSync(home.root).mode & 0o777).toBe(0o700);
    for (const d of ['.config', '.cache', '.local/share', '.local/state', 'tmp']) expect(statSync(path.join(home.root, d)).isDirectory(), d).toBe(true);
    const link = path.join(home.root, '.cache/trivy/db');
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(readlinkSync(link)).toBe(baked);
    expect(readFileSync(path.join(link, 'db.bin'), 'utf8')).toBe('baked');
    home.cleanup();
    expect(existsSync(home.root)).toBe(false);
    // The link target is not deleted with the home.
    expect(readFileSync(path.join(baked, 'db.bin'), 'utf8')).toBe('baked');
    home.cleanup();
  });

  it('a link that points outside the home is refused, and nothing is left behind', () => {
    const before = homesLeft().length;
    expect(() => createRunHome({ '../escape': '/etc' })).toThrow(/outside the home/);
    expect(homesLeft().length).toBe(before);
  });

  it('two homes are different directories', () => {
    const a = createRunHome();
    const b = createRunHome();
    try { expect(a.root).not.toBe(b.root); } finally { a.cleanup(); b.cleanup(); }
  });

  it('withToolEnvSync and withToolEnv delete the home when fn returns or throws', async () => {
    const before = homesLeft().length;
    let seen = '';
    withToolEnvSync(undefined, (env) => { seen = env.HOME; expect(existsSync(env.HOME)).toBe(true); });
    expect(existsSync(seen)).toBe(false);
    expect(() => withToolEnvSync(undefined, () => { throw new Error('boom'); })).toThrow('boom');
    await withToolEnv(undefined, async (env) => { seen = env.HOME; });
    expect(existsSync(seen)).toBe(false);
    await expect(withToolEnv(undefined, async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    expect(homesLeft().length).toBe(before);
  });

  it('spawnInRunHome (the ZAP daemon): the daemon runs in its own home, which is deleted when it exits', async () => {
    const before = homesLeft().length;
    const out = path.join(base, `daemon-${Date.now()}.txt`);
    // The daemon writes its HOME and then blocks on its stdin until the test
    // closes it, so the home is checked while the daemon certainly runs. The
    // test waits for the CONTENT (a whole line), never for the file to exist:
    // `>` creates the file empty before echo writes, and a read in between
    // saw '' (VERDICT-17 F, a race at load ~20-30).
    const { child, home } = spawnInRunHome('test-any', 'sh', ['-c', `echo "$HOME" > '${out}.tmp' && mv '${out}.tmp' '${out}'; read _line`], { stdio: ['pipe', 'ignore', 'ignore'] });
    let gone = false;
    const exited = new Promise<void>((r) => child.on('exit', () => { gone = true; setImmediate(r); }));
    const content = () => (existsSync(out) ? readFileSync(out, 'utf8') : '');
    while (!gone && !content().endsWith('\n')) await new Promise((r) => setTimeout(r, 10));
    expect(gone, 'the daemon exited before its stdin was closed').toBe(false);
    expect(content().trim()).toBe(home.root);
    expect(existsSync(home.root)).toBe(true);
    child.stdin?.end();
    await exited;
    expect(existsSync(home.root)).toBe(false);
    expect(homesLeft().length).toBe(before);
  });

  it('spawnInRunHome: a daemon that cannot start leaves no home behind', async () => {
    const before = homesLeft().length;
    const { child, home } = spawnInRunHome('test-any', path.join(base, 'no-such-daemon'), [], { stdio: 'ignore' });
    await new Promise<void>((r) => child.on('error', () => setImmediate(r)));
    expect(existsSync(home.root)).toBe(false);
    expect(homesLeft().length).toBe(before);
  });

  it('the ZAP daemon is started through spawnInRunHome, never a bare spawn', () => {
    const zap = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'zap.ts'), 'utf8');
    expect(zap).toMatch(/spawnInRunHome\(\s*'zap',\s*zapSh,/);
    expect(zap).not.toMatch(/from 'child_process'/);
  });
});

describe('a spawned tool: the environment and home it really sees', () => {
  const runners: Array<[string, (args: string[]) => Promise<string>]> = [
    ['execArgv', async (args) => (await execArgv('test-any', 'env', args)).stdout],
    ['execShell', async (args) => (await execShell('test-any', `env ${args.join(' ')}`)).stdout],
    ['execFileNoThrow', async (args) => (await execFileNoThrow('test-any', 'env', args)).stdout],
  ];

  for (const [name, run] of runners) {
    it(`${name}: no sentinel secret, a fresh HOME/XDG_* that is gone after the run, and the run tag`, async () => {
      const env = envOf(await run(ENV0));
      for (const k of SECRETS) expect(env[k], k).toBeUndefined();
      for (const k of PROXIES) expect(env[k], k).toBeUndefined();
      expect(Object.values(env)).not.toContain(SENTINEL);
      // The chokepoint forces the PATH: the runner's own, less any directory under a writable
      // root (a clone under /tmp has its node_modules/.bin dropped).
      expect(env.PATH).toBe(__testOnly.trustedPath());
      expect(env.PATH.split(path.delimiter).every((d) => (process.env.PATH ?? '').split(path.delimiter).includes(d))).toBe(true);
      expect(env.HOME.startsWith(path.join(base, 'ch-home-'))).toBe(true);
      expect(env.XDG_CONFIG_HOME).toBe(path.join(env.HOME, '.config'));
      expect(env.XDG_CACHE_HOME).toBe(path.join(env.HOME, '.cache'));
      expect(env[RUN_TAG_ENV]).toMatch(/^\d+-\d+-\d+$/);
      expect(existsSync(env.HOME)).toBe(false);
    });
  }

  it('execFileNoThrow and execShell pass homeLinks: the baked data is linked into the run home', async () => {
    const baked = mkdtempSync(path.join(base, 'baked-'));
    writeFileSync(path.join(baked, 'db.bin'), 'baked');
    const links = { '.cache/tool/db': baked };
    const a = await execFileNoThrow('test-any', 'sh', ['-c', 'readlink "$XDG_CACHE_HOME/tool/db"; cat "$HOME/.cache/tool/db/db.bin"'], { homeLinks: links });
    expect(a.stdout.trim().split('\n')).toEqual([baked, 'baked']);
    const b = await execShell('test-any', 'readlink "$XDG_CACHE_HOME/tool/db"', { homeLinks: links });
    expect(b.stdout.trim()).toBe(baked);
  });

  it('execArgv: an explicit per-tool variable reaches the tool; an explicit worker secret does not', async () => {
    const env = envOf((await execArgv('test-any', 'env', ENV0, { env: { AFL_SKIP_CPUFREQ: '1', DATABASE_URL: 'x' } })).stdout);
    expect(env.AFL_SKIP_CPUFREQ).toBe('1');
    expect(env.DATABASE_URL).toBeUndefined();
  });

  // The plant: repository code run by one tool writes nuclei's config into
  // the home; the next tool run must not see it.
  it('a config planted in $HOME/.config by one run is not there for the next run', async () => {
    const plant = 'mkdir -p "$XDG_CONFIG_HOME/nuclei" "$HOME/.config/nuclei" && printf "include-templates:\\n  - x\\n" > "$XDG_CONFIG_HOME/nuclei/config.yaml" && echo "$HOME"';
    const first = (await execShell('test-any', plant)).stdout.trim();
    expect(first.startsWith(path.join(base, 'ch-home-'))).toBe(true);
    expect(existsSync(first)).toBe(false);
    const second = await execArgv('test-any', 'sh', ['-c', 'echo "$HOME"; ls -A "$XDG_CONFIG_HOME"; test -e "$HOME/.config/nuclei/config.yaml" && echo PLANTED || echo clean']);
    const [home2, ...rest] = second.stdout.trim().split('\n');
    expect(home2).not.toBe(first);
    expect(rest).toEqual(['clean']);
  });

  it('a run that fails or times out still deletes its home', async () => {
    const before = homesLeft().length;
    await expect(execArgv('test-any', 'sh', ['-c', 'exit 3'])).rejects.toBeTruthy();
    await expect(execArgv('test-any', 'sleep', ['5'], { timeout: 200, killGraceMs: 100 })).rejects.toBeTruthy();
    await expect(execArgv('test-any', '/nonexistent/tool-toolenv', [])).rejects.toBeTruthy();
    expect(homesLeft().length).toBe(before);
  });
});

// Every way this code starts a process takes its environment from tool-env.
describe('source check: no process is spawned with the worker environment', () => {
  const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  const files: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      // __fixtures__ is test data, outside the build (tsconfig.json exclude), like the test files.
      if (e.isDirectory()) { if (e.name !== '__fixtures__') walk(p); }
      else if (/\.ts$/.test(e.name) && !/\.(test|itest)\.ts$/.test(e.name)) files.push(p);
    }
  };
  walk(SRC);
  // Another test file writes a temporary fixture into src and deletes it
  // (consent-gate.test.ts, __h2_fixture.ts): a file listed above may be gone.
  const src = (f: string): string => {
    try { return readFileSync(f, 'utf8'); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return ''; throw e; }
  };

  /** The text of each call `name(…)` in `src`, parentheses balanced. */
  const calls = (src: string, name: RegExp): string[] => {
    const out: string[] = [];
    for (const m of src.matchAll(name)) {
      let i = (m.index ?? 0) + m[0].length;
      let depth = 1;
      const start = i;
      let quote = '';
      while (i < src.length && depth > 0) {
        const c = src[i++];
        if (quote) {
          if (c === '\\') i++;
          else if (c === quote) quote = '';
        } else if (c === "'" || c === '"' || c === '`') quote = c;
        else if (c === '(') depth++;
        else if (c === ')') depth--;
      }
      out.push(src.slice(start, i));
    }
    return out;
  };

  it('finds the source tree', () => {
    expect(files.some((f) => f.endsWith(path.join('scanners', 'argv-exec.ts')))).toBe(true);
  });

  it('no non-test source spreads or passes process.env as an environment', () => {
    const bad: string[] = [];
    for (const f of files) {
      const s = src(f);
      if (/\.\.\.\s*process\.env\b|env:\s*process\.env\b|Object\.assign\([^)]*process\.env/.test(s)) bad.push(path.relative(SRC, f));
    }
    expect(bad).toEqual([]);
  });

  /** Source without comments (block and line), so a call quoted in a comment is not counted. */
  // String-aware: a quoted '*/node_modules/*' is not a comment. Strings are kept.
  const code = (s: string) => s.replace(
    /('(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`)|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
    (_m, str: string | undefined) => str ?? '',
  );

  // Every process start goes through spawn/chokepoint.ts: it is the only file
  // that imports a process primitive, it hands the primitive only options that
  // gate() checked, and gate() refuses options without an explicit env. Every
  // caller of the chokepoint builds that env with tool-env.
  const CHOKEPOINT = path.join('services', 'scanners', 'spawn', 'chokepoint.ts');
  const chokepoint = () => code(readFileSync(path.join(SRC, CHOKEPOINT), 'utf8'));
  /** The text of top-level `function name(` … its closing `}` at column 0. */
  const fnText = (s: string, name: string): string => {
    const m = new RegExp(`(?:^|\\n)(?:export )?function ${name}\\(`).exec(s);
    expect(m, `function ${name} in the chokepoint`).not.toBeNull();
    const end = s.indexOf('\n}', m!.index + 1);
    return s.slice(m!.index, end + 2);
  };
  /** Calls of the chokepoint's process starters outside the chokepoint, by file. */
  const starterCalls = (): Array<{ f: string; c: string }> => files
    .filter((f) => !f.endsWith(path.join('spawn', 'chokepoint.ts')))
    .flatMap((f) => calls(code(src(f)), /(?<![\w.])startTool(?:Sync)?\(/g).map((c) => ({ f: path.relative(SRC, f), c })));

  it('every child_process call is in spawn/chokepoint.ts: no other source imports a process primitive', () => {
    const PRIMITIVE = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*)['"](?:node:)?(?:child_process|worker_threads|cluster)['"]/;
    const importers = files.filter((f) => PRIMITIVE.test(code(src(f)))).map((f) => path.relative(SRC, f));
    expect(importers).toEqual([CHOKEPOINT]);
  });

  it('the chokepoint hands child_process only the options gate() checked, and gate() requires an explicit env', () => {
    const s = chokepoint();
    // The raw primitives are bound only in ORIGINAL and impl (the lockdown wraps them in a refusing guard).
    const outside = s.replace(/\nconst ORIGINAL = Object\.freeze\(\{[\s\S]*?\n\}\);/, '').replace(/\nconst impl = \{[\s\S]*?\n\};/, '');
    expect(outside).not.toMatch(/\b(?:cp|CP|ORIGINAL)\.(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\b/);
    // impl's process starters are called once each, with gate()'s result. The one other spawn is
    // startSandboxed (the repo-runner agent's, refused in the scanner: it needs root): its options are
    // written out in full at the call, with the caller's explicit env and nothing of this process's.
    expect(calls(s, /(?<![\w.])impl\.spawn\(/g)).toEqual([
      'g.file, g.args, g.opts as cp.SpawnOptions)',
      'program, [...args], { uid, gid, cwd, env: { ...env }, stdio, detached: true, shell: false })',
    ]);
    expect(calls(s, /(?<![\w.])impl\.execFileSync\(/g)).toEqual(['g.file, g.args, g.opts as object)']);
    expect(fnText(s, 'startTool')).toMatch(/const g = gate\(adapter, program, args, options, SPAWN_KEYS\);\s*return admitted\(\(\) => impl\.spawn\(/);
    expect(fnText(s, 'startToolSync')).toMatch(/const g = gate\(adapter, program, args, \{ encoding: 'utf-8', \.\.\.options \}, SYNC_KEYS\);\s*return String\(impl\.execFileSync\(/);
    // gate() refuses options without an env, and the tool's env is built from that env alone.
    expect(fnText(s, 'gate')).toMatch(/const opts = checkOptions\([\s\S]*opts\.env = checkEnv\(adapter, program, opts\.env as Record<string, unknown>, c\.bare\)/);
    expect(fnText(s, 'checkOptions')).toMatch(/if \(!out\.env \|\| typeof out\.env !== 'object'\) refuse\(adapter, program, 'no environment/);
    for (const name of ['checkOptions', 'checkEnv', 'gate', 'startTool', 'startToolSync']) {
      expect(fnText(s, name), name).not.toMatch(/process\.env/);
    }
    // The option types make env required, not optional.
    expect(s).toMatch(/export interface ToolStartOptions \{[^}]*\n\s*env: Record<string, string \| undefined>;/);
    expect(s).toMatch(/export interface ToolSyncOptions \{[^}]*\n\s*env: Record<string, string \| undefined>;/);
  });

  it('the chokepoint refuses, at run time, a start that carries no env (it never falls back to the worker\'s)', () => {
    for (const opts of [{}, { env: undefined }, { cwd: '/' }]) {
      expect(() => startTool('test-any', 'true', [], opts as never)).toThrow(/no environment/);
      expect(() => startToolSync('test-any', 'true', [], opts as never)).toThrow(/no environment/);
    }
    expect(takeRefusals('test-any').map((r) => r.reason)).toEqual(Array(6).fill('no environment: a tool never inherits the worker\'s environment'));
    // Positive control: the same start with an explicit (empty) env runs.
    expect(startToolSync('test-any', 'true', [], { env: {} })).toBe('');
  });

  it('every chokepoint start outside the chokepoint passes an env, and its file takes that env from tool-env', () => {
    const all = starterCalls();
    // An `env` option key (`env: …` or the `{ …, env }` shorthand), not a `.env` read.
    expect(all.filter(({ c }) => !/(?<![.\w])env\s*(?::|,|\})/.test(c)).map(({ f, c }) => `${f}: ${c.slice(0, 80).replace(/\s+/g, ' ')}`)).toEqual([]);
    const bad = [...new Set(all.map(({ f }) => f))].filter((f) => !f.endsWith(path.join('scanners', 'tool-env.ts'))
      && !/from '\.\/tool-env\.js'/.test(src(path.join(SRC, f))));
    expect(bad).toEqual([]);
    // argv-exec (startTool, startToolSync), tool-env (spawnInRunHome), container-isolation (docker run).
    expect(all.length).toBeGreaterThanOrEqual(4);
  });

  it('tool-env spawns only in spawnInRunHome, with toolEnv and that run home', () => {
    const s = code(readFileSync(path.join(SRC, 'services', 'scanners', 'tool-env.ts'), 'utf8'));
    const spawns = calls(s, /(?<![\w.])startTool\(/g);
    expect(spawns).toHaveLength(1);
    expect(spawns[0]).toMatch(/env:\s*toolEnv\(explicit,\s*home\.env\)/);
  });

  it('argv-exec spawns with toolEnv and a run home only', () => {
    const s = code(readFileSync(path.join(SRC, 'services', 'scanners', 'argv-exec.ts'), 'utf8'));
    const spawns = calls(s, /(?<![\w.])startTool\(/g);
    expect(spawns).toHaveLength(1);
    expect(spawns[0]).toMatch(/env:\s*toolEnv\(options\.env,\s*home\.env,/);
    const syncs = calls(s, /(?<![\w.])startToolSync\(/g);
    expect(syncs).toHaveLength(1);
    expect(syncs[0]).toMatch(/env:\s*toolEnv\(options\.env,\s*home\.env\)/);
  });

  it('simple-git instances get an explicit environment', () => {
    const bad: string[] = [];
    for (const f of files) {
      const s = src(f);
      for (const m of s.matchAll(/simpleGit\(([^;]*);/g)) if (!/\benv\b/.test(m[0])) bad.push(`${path.relative(SRC, f)}: ${m[0].slice(0, 80)}`);
    }
    expect(bad).toEqual([]);
  });
});
