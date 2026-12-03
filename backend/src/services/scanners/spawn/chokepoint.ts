/**
 * THE SPAWN CHOKEPOINT. The only file in backend/src that may reference a
 * process-starting or code-evaluating primitive: child_process,
 * worker_threads, cluster, vm, process.binding, process.dlopen,
 * getBuiltinModule, eval, the Function constructors, and bullmq's Worker.
 * `chokepoint.static.test.ts` fails if any other shipped file names one of
 * them (as an identifier, member, element-access key or string, also one
 * built from literal pieces), imports this file's internals, or lists a
 * spawning package in backend/package.json. A file that needs to start
 * something calls one of the public functions here:
 *
 *   startTool(adapter, program, args, options)       a child process (spawn)
 *   startToolSync(adapter, program, args, options)   a synchronous run (execFileSync)
 *   startToolThread(adapter, worker, options)        a worker_threads Worker (worker: a name)
 *   startQueueWorker(adapter, queue, processor, opts) a bullmq Worker (in-process processor only)
 *   startSandboxed(adapter, program, args, options)  the repo-runner agent only: a process as a session uid
 *
 * ── Repository code never starts here (docs/security/repo-code-isolation.md) ──
 * With the opt-in and a repo-runner session for the scan (repoCodeAllowed), a start
 * that would run repository code (in a `gated` adapter: any program that is not a
 * read-only reviewed tool or a leg still carrying its neutralisation; in oxlint and
 * vale: a run without their neutralisation) is REPLACED by a start of the product's
 * own client (repo-runner/client-main), which runs the same argument vector in the
 * repo-runner container and relays its output, exit status and report files. Outside
 * the test runner there is no branch that starts such a program in this container:
 * without a session the start is refused.
 *
 * ── The runtime allowlist (every call, also outside tests) ──────────────────
 * `adapter` names the calling file's declaration in repo-code-classes.ts
 * (`trivy` -> SCANNER_FILE_CLASSES['trivy.ts'], or NON_SCANNER_SPAWNERS).
 * A call is REFUSED, with a thrown ToolRefusedError that the scan reports as a
 * tool error (never a silent pass), when:
 *  - the adapter is not declared, or the call does not come from the
 *    adapter's own file (the nearest caller frame outside the forwarding
 *    helpers must be that file);
 *  - the program is not one of the adapter's declared programs; is a relative
 *    path; resolves (after realpath, through symlinks) under the scan target
 *    or a writable directory (/scan-target, /tmp, the OS temp dir, /var/tmp,
 *    /dev/shm); or is a shell, interpreter, package manager or build tool in
 *    an adapter that is not gated;
 *  - the adapter is gated and the operator did not opt in
 *    (CODEHARDENER_RUN_REPO_CODE=1): only its reviewed-safe programs and its
 *    reviewed neutralised legs (checkov's and pa11y's default runs) may start;
 *    an opt-in-only neutralised leg (libyear's npm) is refused without the
 *    opt-in and, with it, must still carry its neutralisation;
 *  - the final options carry `shell` (own, spread, or inherited from a
 *    prototype), an unknown option key, or no environment; or the
 *    environment points a loader variable (LD_PRELOAD, NODE_OPTIONS,
 *    PYTHONPATH, ...) at the target or a relative path;
 *  - an interpreter is given a script under the target, or code with an exec
 *    primitive; a neutralised tool is run without its neutralisation (its
 *    private config, `--ignore-scripts`, `-I`, ...); tar, git, docker, find,
 *    curl or timeout get an argument that runs a program or a repository
 *    configuration (per tool, below).
 * Bare program names are resolved on the worker's own PATH as it was when
 * this module loaded (each entry absolute and outside the writable roots),
 * and that PATH is what the tool gets: a caller cannot point PATH elsewhere.
 * The declarations and the per-tool rules are a deep-frozen copy taken at
 * load, built on objects with no prototype, so a key put on Object.prototype
 * declares nothing.
 *
 * ── The process-wide lockdown ───────────────────────────────────────────────
 * When this module loads (outside the test runner) it replaces the
 * process-starting functions of child_process (and ChildProcess.prototype.spawn),
 * worker_threads and cluster, the vm builtins, process.binding /
 * _linkedBinding, and process.dlopen with guards, keeping the originals for
 * itself. The guards let through only this module's own starts, the reviewed
 * dependencies (by the real path of their package in the application's own
 * node_modules) and native addons inside that node_modules. eval and the
 * Function constructors are denied by the static rule only.
 *
 * ── What this is, and is not ────────────────────────────────────────────────
 * A GUARDRAIL against developer mistakes (an adapter starting an undeclared
 * program, a shell, a program from the target, a gated tool without the
 * opt-in), checked in the same process as the code it checks. It does NOT
 * contain code that is already running inside the scanner process: such code
 * can run before this module loads, rewrite the stack it reads the caller
 * from, change an argument or a symlink between the check and the exec, or
 * pass code to an allowed interpreter. The security boundary is the scanner
 * container and the default-off CODEHARDENER_RUN_REPO_CODE rule (README,
 * "Running repository code").
 */
import * as cp from 'child_process';
import * as wt from 'worker_threads';
import * as nodeModule from 'module';
import { Worker as BullWorker, type Processor, type WorkerOptions } from 'bullmq';
import * as fsSync from 'fs';
import { AsyncLocalStorage } from 'async_hooks';
import os from 'os';
import path from 'path';
import { SCANNER_FILE_CLASSES, REVIEWED_SAFE_TOOLS, NON_SCANNER_SPAWNERS, DOCKER_REVIEWED_IMAGES, type ScannerFileClass } from '../repo-code-classes.js';
import { repoCodeAllowed } from '../repo-code.js';
import { repoCodeIsolationRequired, repoCodeSessionId, sessionIdOf } from '../repo-code-isolation.js';
import { RUNNER_ADDR_ENV, RUNNER_KEY_FILE_ENV } from '../../../repo-runner/client.js';
import { isCleanAbsolute, scratchRootsOf } from '../../../repo-runner/wire.js';
import { claimedRepoCodeScratch } from '../repo-code-scratch.js';
import { SCAN_TARGET_ROOT } from '../scan-target-path.js';

export type ToolChild = cp.ChildProcess;
export type ToolThread = wt.Worker;
export type ToolQueueWorker<T> = BullWorker<T>;

/** The real filesystem, past any test module mock (tool-env.ts creates run homes with it). */
export const realFsSync: typeof fsSync = (process as unknown as { getBuiltinModule(id: string): typeof fsSync }).getBuiltinModule('fs');

/** A refused start. `code` is always TOOL_REFUSED; the message names adapter, program and reason. */
export class ToolRefusedError extends Error {
  readonly code = 'TOOL_REFUSED';
  constructor(readonly adapter: string, readonly program: string, readonly reason: string) {
    super(`tool_error: refused to start ${JSON.stringify(program)} for ${JSON.stringify(adapter)}: ${reason}`);
    this.name = 'ToolRefusedError';
  }
}

export function isToolRefused(e: unknown): e is ToolRefusedError {
  return e instanceof ToolRefusedError || (typeof e === 'object' && e !== null && (e as { code?: unknown }).code === 'TOOL_REFUSED');
}

/**
 * One refused start. `scanId` and `scanner` are the refusal scope the start ran in (withRefusalScope): the
 * pipeline runs each scanner in its own scope, so a refusal is the running scanner's whatever id it was
 * recorded under (the adapter's, a helper's such as file-walk, or `(lockdown)`).
 */
export interface Refusal { adapter: string; program: string; reason: string; at: number; scanId?: string; scanner?: string }
/** Where a refusal happened: the scan, and the scanner running (absent in the pipeline's own steps). */
export interface RefusalScope { scanId: string; scanner?: string }
/**
 * Process-wide (one record however often a test runner re-instantiates this module), so the test runner's
 * setup hook (tests/helpers/no-silent-refusals.ts) can fail a test that left a refusal behind.
 */
const RECORD_SYMBOL = Symbol.for('codehardener.chokepoint.refusals');
const SCOPE_SYMBOL = Symbol.for('codehardener.chokepoint.refusal-scope');
const G = globalThis as unknown as Record<symbol, unknown>;
const REFUSALS: Refusal[] = (G[RECORD_SYMBOL] as Refusal[] | undefined) ?? (G[RECORD_SYMBOL] = []) as Refusal[];
const SCOPE: AsyncLocalStorage<RefusalScope> = (G[SCOPE_SYMBOL] as AsyncLocalStorage<RefusalScope> | undefined)
  ?? (G[SCOPE_SYMBOL] = new AsyncLocalStorage<RefusalScope>()) as AsyncLocalStorage<RefusalScope>;

/**
 * Run `fn` in a refusal scope: every refusal recorded while it (or anything it starts: promises, timers,
 * a child's event handlers) runs carries `scope`. The pipeline gives each scanner one.
 */
export function withRefusalScope<T>(scope: RefusalScope, fn: () => T): T {
  return SCOPE.run(Object.freeze({ scanId: String(scope.scanId), ...(scope.scanner === undefined ? {} : { scanner: String(scope.scanner) }) }), fn);
}

/** The refusals that `match`, removed from the record (oldest first). */
export function takeRefusalsWhere(match: (r: Refusal) => boolean): Refusal[] {
  const out: Refusal[] = [];
  for (let i = REFUSALS.length - 1; i >= 0; i--) {
    if (match(REFUSALS[i])) out.unshift(...REFUSALS.splice(i, 1));
  }
  return out;
}

/** The refusals recorded since the last call (for `adapter`, or all), removed from the record. */
export function takeRefusals(adapter?: string): Refusal[] {
  return takeRefusalsWhere((r) => adapter === undefined || r.adapter === adapter);
}

/** Depth of `stillNeutralised` probes: a rule that does not hold there is an answer, not a refusal to record. */
const PROBING = { depth: 0 };
class ProbeMiss extends Error {}

function refuse(adapter: string, program: string, reason: string): never {
  if (PROBING.depth > 0) throw new ProbeMiss(reason);
  const scope = SCOPE.getStore();
  REFUSALS.push({ adapter, program, reason, at: Date.now(), ...(scope ? { scanId: scope.scanId, ...(scope.scanner === undefined ? {} : { scanner: scope.scanner }) } : {}) });
  if (REFUSALS.length > 1000) REFUSALS.splice(0, REFUSALS.length - 1000);
  throw new ToolRefusedError(adapter, program, reason);
}

// ─── Mode ────────────────────────────────────────────────────────────────────

/**
 * The test runner (vitest sets VITEST=true and NODE_ENV=test) gets no
 * lockdown, so test files can start their own fixtures, and may register
 * test-only adapters. Decided once, when this module loads: changing the
 * environment later changes nothing. The images set NODE_ENV=production.
 */
const TEST_MODE = process.env.VITEST === 'true' && process.env.NODE_ENV === 'test';

// ─── Frozen rules ────────────────────────────────────────────────────────────

/**
 * A deep, frozen copy whose objects have NO prototype: a key that is not the copy's own (a missing
 * declaration, an absent `tools` list) reads as undefined even when Object.prototype carries it.
 */
function deepFreezeCopy<T>(v: T): T {
  const copy = (x: unknown): unknown => {
    if (Array.isArray(x)) return Object.freeze(x.map(copy));
    if (x && typeof x === 'object') {
      const o: Record<string, unknown> = Object.create(null);
      for (const k of Object.keys(x)) o[k] = copy((x as Record<string, unknown>)[k]);
      return Object.freeze(o);
    }
    return x;
  };
  return copy(JSON.parse(JSON.stringify(v))) as T;
}

/** `o[k]` only when it is `o`'s own key (never one inherited from a prototype). */
const own = <V>(o: Readonly<Record<string, V>>, k: string): V | undefined => (Object.hasOwn(o, k) ? o[k] : undefined);

interface Decl {
  kind: ScannerFileClass['kind'];
  programs: readonly string[];
  tools?: readonly string[];
  alsoNeutralised?: { programs: readonly string[] };
  optInNeutralised?: { programs: readonly string[] };
  interpreters?: readonly { program: string }[];
  /** Value-checked exceptions (zap's launcher and scripts, llm-agent's worker). */
  exception?: 'zap' | 'llm-grep-worker';
  /** May start a worker_threads Worker / a bullmq Worker. */
  thread?: boolean;
  queue?: boolean;
  /** The repo-runner agent: may call startSandboxed. */
  sandbox?: boolean;
  /** Report files the adapter reads inside the target after a step run in the repo-runner. */
  targetOutputs?: readonly string[];
}

function declsFrom(): Readonly<Record<string, Decl>> {
  const out: Record<string, Decl> = {};
  for (const [file, c] of Object.entries(SCANNER_FILE_CLASSES)) {
    const id = file.replace(/\.ts$/, '');
    out[id] = {
      kind: c.kind,
      programs: c.programs,
      tools: c.kind === 'neutralised' ? c.tools : undefined,
      alsoNeutralised: c.kind === 'gated' && c.alsoNeutralised ? { programs: c.alsoNeutralised.programs } : undefined,
      optInNeutralised: c.kind === 'gated' && c.optInNeutralised ? { programs: c.optInNeutralised.programs } : undefined,
      interpreters: c.kind === 'reviewed-safe' && c.interpreters ? c.interpreters.map((i) => ({ program: i.program })) : undefined,
      exception: id === 'zap' ? 'zap' : id === 'llm-agent' ? 'llm-grep-worker' : undefined,
      thread: id === 'llm-agent',
      targetOutputs: c.kind === 'gated' ? c.targetOutputs : undefined,
    };
  }
  for (const [id, s] of Object.entries(NON_SCANNER_SPAWNERS)) {
    out[id] = { kind: s.kind ?? 'helper', programs: s.programs, queue: s.queue === true, sandbox: s.sandbox === true };
  }
  return out;
}

/** The declarations as they were at load, deep-frozen. */
const DECLS: Readonly<Record<string, Decl>> = deepFreezeCopy(declsFrom());
const SAFE: Readonly<Record<string, { why: string; onlyIn?: readonly string[] }>> = deepFreezeCopy(REVIEWED_SAFE_TOOLS);
const IMAGES: readonly string[] = deepFreezeCopy([...DOCKER_REVIEWED_IMAGES]);

/** Never started outside a gated adapter (with the opt-in): shells, interpreters, package managers, build tools. */
const RISKY = Object.freeze(new Set([
  'sh', 'bash', 'dash', 'zsh', 'ash', 'ksh', 'csh', 'tcsh', 'fish', 'busybox', 'env', 'xargs', 'nohup', 'nice', 'setsid', 'su', 'sudo', 'doas',
  'node', 'nodejs', 'deno', 'bun', 'tsx', 'ts-node', 'python', 'python2', 'python3', 'pypy', 'pypy3', 'perl', 'ruby', 'php', 'lua', 'java', 'Rscript',
  'npm', 'npx', 'yarn', 'pnpm', 'corepack', 'pip', 'pip3', 'pipx', 'poetry', 'uv', 'bundle', 'gem', 'rake', 'composer', 'cargo', 'go', 'mvn',
  'gradle', './gradlew', 'gradlew', 'make', 'cmake', 'ninja', 'terraform', 'tofu', 'ansible', 'ansible-playbook', 'pytest', 'jest', 'mocha',
]));
const SHELLS = Object.freeze(new Set(['sh', 'bash', 'dash', 'zsh', 'ash', 'ksh', 'csh', 'tcsh', 'fish', 'busybox']));
const INTERPRETERS = Object.freeze(new Set(['node', 'nodejs', 'python', 'python2', 'python3', 'pypy', 'pypy3', 'perl', 'ruby', 'php', 'deno', 'bun', 'tsx', 'ts-node']));

// ─── Paths ───────────────────────────────────────────────────────────────────

function real(p: string): string {
  try { return realFsSync.realpathSync(p); } catch { return path.resolve(p); }
}

/** Directories no program may come from (the scan target and every directory a scanned repository's code can write). */
const WRITABLE_ROOTS: readonly string[] = Object.freeze([...new Set(
  [SCAN_TARGET_ROOT, '/scan-target', '/tmp', '/var/tmp', '/dev/shm', os.tmpdir()].flatMap((r) => [path.resolve(r), real(r)]),
)]);
const TARGET_ROOTS: readonly string[] = Object.freeze([...new Set([SCAN_TARGET_ROOT, '/scan-target'].flatMap((r) => [path.resolve(r), real(r)]))]);

const under = (p: string, roots: readonly string[]) => roots.some((r) => p === r || p.startsWith(r.endsWith('/') ? r : `${r}/`));
/** Test runner only (empty otherwise): directories a test declares to be the scan target (`__testOnly.treatAsTarget`). */
const TEST_TARGETS: string[] = [];
const targetRoots = (): readonly string[] => (TEST_MODE && TEST_TARGETS.length ? [...TARGET_ROOTS, ...TEST_TARGETS] : TARGET_ROOTS);
const isUnderTarget = (p: string) => under(path.resolve(p), targetRoots()) || under(real(p), targetRoots());

/** The worker's PATH at load: absolute entries outside the writable roots. Tools get exactly this PATH. */
const TRUSTED_PATH_DIRS: readonly string[] = Object.freeze((process.env.PATH ?? '').split(path.delimiter)
  .filter((d) => d !== '' && path.isAbsolute(d) && !under(path.resolve(d), WRITABLE_ROOTS) && !under(real(d), WRITABLE_ROOTS)));
const TRUSTED_PATH = TRUSTED_PATH_DIRS.join(path.delimiter);

/**
 * Test runner only: fixture directories a test declared with
 * `__testOnly.trustTestDir` (its fake tool bin, a fake ZAP install). They are
 * exempt from the writable-root rule, and the PATH is read at call time (the
 * test's own PATH, filtered by the same rule) so a test can put fakes first or
 * take a tool away. Outside the test runner this set stays empty and the PATH
 * is the one fixed at load.
 */
const TEST_DIRS: string[] = [];
const testTrusted = (p: string): boolean => TEST_MODE && TEST_DIRS.length > 0 && (under(path.resolve(p), TEST_DIRS) || under(real(p), TEST_DIRS));
const writable = (p: string): boolean => isUnderTarget(p) || (!testTrusted(p) && (under(path.resolve(p), WRITABLE_ROOTS) || under(real(p), WRITABLE_ROOTS)));
function pathDirs(): readonly string[] {
  if (!TEST_MODE) return TRUSTED_PATH_DIRS;
  return (process.env.PATH ?? '').split(path.delimiter).filter((d) => d !== '' && path.isAbsolute(d) && !writable(d));
}
const toolPath = (): string => (TEST_MODE ? pathDirs().join(path.delimiter) : TRUSTED_PATH);

function resolveOnTrustedPath(name: string): string | null {
  for (const d of pathDirs()) {
    const p = path.join(d, name);
    try {
      const st = realFsSync.statSync(p);
      if (st.isFile()) return p;
    } catch { /* not here */ }
  }
  return null;
}

/** The scanners directory (this file lives in `<scanners>/spawn/`). */
const SCANNERS_DIR = path.resolve(__dirname, '..');
/** The application's own node_modules (dist/... or src/... -> backend root). */
const APP_NODE_MODULES = (() => {
  let d = SCANNERS_DIR;
  for (let i = 0; i < 8; i++) {
    const nm = path.join(d, 'node_modules');
    if (realFsSync.existsSync(nm)) return real(nm);
    d = path.dirname(d);
  }
  return '/nonexistent-node-modules';
})();

// ─── The caller ──────────────────────────────────────────────────────────────

/** Files that only forward their caller's adapter id; the caller is the frame behind them. */
const FORWARDERS = Object.freeze(new Set(['chokepoint', 'argv-exec', 'execFileNoThrow', 'run-tool', 'tool-env']));

function stackFiles(): string[] {
  const limit = Error.stackTraceLimit;
  Error.stackTraceLimit = 100;
  const stack = new Error('caller').stack ?? '';
  Error.stackTraceLimit = limit;
  const files: string[] = [];
  for (const line of stack.split('\n').slice(1)) {
    const m = line.match(/\(?((?:file:\/\/)?\/[^()]+?):\d+:\d+\)?\s*$/);
    if (m) files.push(m[1].replace(/^file:\/\//, ''));
  }
  return files;
}

const idOf = (file: string) => path.basename(file).replace(/\.(test|spec)\.(ts|js|mjs|cjs)$/, '.test').replace(/\.(ts|js|mjs|cjs|mts|cts)$/, '');

/** The calling file's adapter id: the nearest frame outside the forwarders, node internals and node_modules. */
function callerOf(): { id: string; file: string } | null {
  for (const f of stackFiles()) {
    if (f.includes('/node_modules/') || f.startsWith('node:')) continue;
    const id = idOf(f);
    if (FORWARDERS.has(id)) continue;
    return { id, file: f };
  }
  return null;
}

function checkCaller(adapter: string, program: string): void {
  const c = callerOf();
  // The test runner's own files (a test, a test helper) may drive any adapter directly.
  if (TEST_MODE && c && (c.id.endsWith('.test') || c.file.includes('/tests/'))) return;
  if (!c) refuse(adapter, program, 'no calling file could be identified');
  if (c.id !== adapter) refuse(adapter, program, `called from ${path.basename(c.file)}, not from the adapter's own file`);
}

// ─── Test-only adapters ──────────────────────────────────────────────────────

interface TestAdapter { programs: readonly string[] | '*'; anyRoot: boolean }
const TEST_ADAPTERS = new Map<string, TestAdapter>();
/**
 * `test-any`: the id tests use to drive the spawn helpers (argv-exec,
 * execFileNoThrow, run-tool, tool-env) directly with their own fixture
 * programs. It exists only in the test runner. It is registered here, not
 * in a vitest setup file, because a setup file would load this module before
 * a test file's `vi.mock('child_process')`, and its spawns would then miss
 * the mock.
 */
if (TEST_MODE) TEST_ADAPTERS.set('test-any', Object.freeze({ programs: '*', anyRoot: true }));

/**
 * INTERNAL, test runner only: declare an adapter id for a test's own fixture
 * programs. Refused outside the test runner (TEST_MODE is fixed at load), and
 * the static test refuses any shipped file that imports it.
 */
export const __testOnly = Object.freeze({
  registerTestAdapter(id: string, programs: readonly string[] | '*', opts: { anyRoot?: boolean } = {}): void {
    if (!TEST_MODE) throw new Error('registerTestAdapter: only in the test runner');
    if (own(DECLS, id)) throw new Error(`registerTestAdapter: ${id} is a real adapter`);
    TEST_ADAPTERS.set(id, Object.freeze({ programs: programs === '*' ? '*' : Object.freeze([...programs]), anyRoot: opts.anyRoot === true }));
  },
  /** A test's fixture directory (fake tool bin, fake ZAP install): exempt from the writable-root rule. */
  trustTestDir(dir: string): void {
    if (!TEST_MODE) throw new Error('trustTestDir: only in the test runner');
    if (!path.isAbsolute(dir)) throw new Error('trustTestDir: an absolute directory');
    for (const d of [path.resolve(dir), real(dir)]) if (!TEST_DIRS.includes(d)) TEST_DIRS.push(d);
  },
  untrustTestDirs(): void { TEST_DIRS.length = 0; TEST_TARGETS.length = 0; },
  /** A test's stand-in for /scan-target (which a dev host does not have): treated exactly as the target. */
  treatAsTarget(dir: string): void {
    if (!TEST_MODE) throw new Error('treatAsTarget: only in the test runner');
    for (const d of [path.resolve(dir), real(dir)]) if (!TEST_TARGETS.includes(d)) TEST_TARGETS.push(d);
  },
  /** Record (and throw) a refusal under any id, e.g. `(lockdown)`, which the test runner (no lockdown) cannot produce. */
  refuseAs(adapter: string, program: string, reason: string): never {
    if (!TEST_MODE) throw new Error('refuseAs: only in the test runner');
    return refuse(adapter, program, reason);
  },
  lockdownInstalled: () => LOCKDOWN.installed,
  trustedPath: () => toolPath(),
  testMode: () => TEST_MODE,
});

// ─── Options and environment ─────────────────────────────────────────────────

const SPAWN_KEYS = Object.freeze(new Set(['cwd', 'env', 'stdio', 'detached', 'windowsHide']));
const SYNC_KEYS = Object.freeze(new Set(['cwd', 'env', 'stdio', 'encoding', 'timeout', 'maxBuffer', 'input', 'windowsHide', 'killSignal']));
/** Inert for spawn (it reads only its own named options): argv-exec's run bounds, for test doubles. */
const RUN_BOUNDS = Symbol.for('codehardener.argv-exec.bounds');

/** Variables that make a program load code from a path or a flag. */
const LOADER_VARS = Object.freeze(new Set([
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'NODE_OPTIONS', 'NODE_PATH', 'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME', 'PYTHONUSERBASE',
  'PERL5LIB', 'PERL5OPT', 'PERLLIB', 'RUBYLIB', 'RUBYOPT', 'BASH_ENV', 'ENV', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS',
  'CLASSPATH', 'GIT_EXEC_PATH', 'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_PAGER', 'PAGER', 'EDITOR', 'VISUAL', 'GIT_EDITOR', 'GIT_EXTERNAL_DIFF',
  'GIT_PROXY_COMMAND', 'GIT_TEMPLATE_DIR', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'GIT_CONFIG', 'GIT_DIR', 'GIT_WORK_TREE',
  'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_ATTR_SOURCE',
  'GOFLAGS', 'PROMPT_COMMAND', 'ZDOTDIR', 'NPM_CONFIG_USERCONFIG', 'NPM_CONFIG_GLOBALCONFIG', 'npm_config_userconfig', 'npm_config_globalconfig',
]));

/**
 * One piece of a loader variable's value that names a place code can be loaded from and that a scanned
 * repository's code could have written: the target, a writable root (/tmp, the OS temp dir, /var/tmp,
 * /dev/shm), or a relative or home-relative path (resolved against whatever the cwd is).
 */
function loaderPathUnsafe(part: string): boolean {
  if (part.startsWith('.') || part.startsWith('~')) return true;
  if (path.isAbsolute(part)) return writable(part);
  return part.includes('/');
}

function checkOptions(adapter: string, program: string, options: unknown, keys: ReadonlySet<string>): Record<string | symbol, unknown> {
  if (options === null || typeof options !== 'object') refuse(adapter, program, 'options must be an object carrying `env`');
  const o = options as Record<string | symbol, unknown>;
  // `shell` read through the prototype chain: own, spread, or inherited all count.
  if ((o as { shell?: unknown }).shell) refuse(adapter, program, 'shell: true');
  for (const proto of [Object.prototype, Object.getPrototypeOf(o)]) {
    if (proto && ['shell', 'env', 'argv0', 'uid', 'gid', 'cwd', 'execPath', 'execArgv'].some((k) => Object.prototype.hasOwnProperty.call(proto, k))) {
      refuse(adapter, program, 'an options key is inherited from a prototype');
    }
  }
  const out: Record<string | symbol, unknown> = Object.create(null);
  for (const k of Reflect.ownKeys(o)) {
    if (k === RUN_BOUNDS) { out[k] = o[k]; continue; }
    if (typeof k !== 'string' || !keys.has(k)) {
      if (k === 'shell' && (o[k] === false || o[k] === undefined)) continue;
      refuse(adapter, program, `option ${String(k)} is not allowed`);
    }
    out[k] = o[k];
  }
  out.shell = false;
  if (!out.env || typeof out.env !== 'object') refuse(adapter, program, 'no environment: a tool never inherits the worker\'s environment');
  if (out.cwd !== undefined && typeof out.cwd !== 'string') refuse(adapter, program, 'cwd must be a string');
  return out;
}

function checkEnv(adapter: string, program: string, env: Record<string, unknown>, bare: boolean): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  for (const [k, v] of Object.entries(env)) {
    if (v === undefined) continue;
    if (typeof v !== 'string') refuse(adapter, program, `env ${k} is not a string`);
    // npm reads every npm_config_* variable as a setting (npm_config_ignore_scripts=false undoes --ignore-scripts).
    if (/^npm_config_/i.test(k) && !LOADER_VARS.has(k)) refuse(adapter, program, `env ${k} sets an npm option`);
    if (LOADER_VARS.has(k) || /^DYLD_/.test(k)) {
      const parts = v.split(/[\s:;=]+/).filter(Boolean);
      if (parts.some(loaderPathUnsafe)) refuse(adapter, program, `env ${k} points into the scan target, a writable directory or a relative path`);
      if (k === 'NODE_OPTIONS' && /(^|\s)(-r|--require|--import|--loader|--experimental-loader)\b/.test(v)) refuse(adapter, program, 'NODE_OPTIONS loads a module');
      if (/^GIT_(SSH|SSH_COMMAND|EXEC_PATH|PAGER|EDITOR|EXTERNAL_DIFF|PROXY_COMMAND|TEMPLATE_DIR|CONFIG_PARAMETERS)$/.test(k)) refuse(adapter, program, `env ${k} names a program or config for git`);
    }
    out[k] = v;
  }
  // GIT_CONFIG_COUNT/KEY_n/VALUE_n: the same key rule as `git -c`.
  if (out.GIT_CONFIG_COUNT !== undefined && !/^\d{1,3}$/.test(out.GIT_CONFIG_COUNT)) refuse(adapter, program, 'env GIT_CONFIG_COUNT is not a count');
  const n = Number(out.GIT_CONFIG_COUNT ?? 0);
  for (let i = 0; i < n; i++) gitConfigOk(adapter, program, `${out[`GIT_CONFIG_KEY_${i}`] ?? ''}=${out[`GIT_CONFIG_VALUE_${i}`] ?? ''}`);
  // The forced values go AFTER the caller's pairs: git applies the last value of a key, and these
  // variables outrank every configuration file, the scanned checkout's own .git/config included.
  // Then the pairs for the names the current scan target's own configuration chose (targetGitPairs).
  const forced = [...GIT_FORCED_ENV_CONFIG, ...targetGitPairs()];
  forced.forEach(([key, value], j) => {
    out[`GIT_CONFIG_KEY_${n + j}`] = key;
    out[`GIT_CONFIG_VALUE_${n + j}`] = value;
  });
  out.GIT_CONFIG_COUNT = String(n + forced.length);
  if (out.GIT_ASKPASS !== undefined && out.GIT_ASKPASS !== '/bin/true') refuse(adapter, program, 'GIT_ASKPASS is not /bin/true');
  if (out.SSH_ASKPASS !== undefined && out.SSH_ASKPASS !== '/bin/true') refuse(adapter, program, 'SSH_ASKPASS is not /bin/true');
  // No git process a tool run starts (git itself, or the git a tool such as gitleaks runs) fetches a missing
  // object on demand. A scanned checkout's own .git/config can declare a promisor remote
  // (extensions.partialClone, remote.<name>.promisor) whose transport is a command of its choosing
  // (remote.<name>.uploadpack, core.sshCommand): a read that meets a missing object (ls-files expanding a
  // sparse index, archive, log -p) then starts that command. Measured with git 2.52.1 and 2.54.0: with this
  // variable set the fetch is not attempted. No product call needs a lazy fetch (its clones are shallow,
  // never filtered), so there is no exemption, and a caller that passes any other value is refused.
  if (out[GIT_NO_LAZY_FETCH] !== undefined && out[GIT_NO_LAZY_FETCH] !== '1') refuse(adapter, program, `env ${GIT_NO_LAZY_FETCH} is not 1 (it would let git fetch missing objects through a transport the scanned repository names)`);
  out[GIT_NO_LAZY_FETCH] = '1';
  if (bare) out.PATH = toolPath();
  else if (out.PATH !== undefined) out.PATH = toolPath();
  return out;
}

/** Forced to `1` in the environment of every start (checkEnv). */
const GIT_NO_LAZY_FETCH = 'GIT_NO_LAZY_FETCH';

/**
 * git configuration forced through the ENVIRONMENT of every start (GIT_CONFIG_COUNT/KEY_n/VALUE_n), so
 * that it also reaches the git a tool runs itself (gitleaks runs `git log -p`; other tools run
 * `git status` or `git ls-files`), which the `-c` arguments of GIT_FORCED never reach. git reads these
 * variables after every configuration file and before `-c`.
 *
 * A scan target that was not cloned by the product carries its own .git/config, and each key here
 * names a program in it. Measured 2026-11-14 with git 2.54.0 and 2.52.1 (the scanner image), on a
 * checkout whose "program" only creates a marker file:
 *
 *   core.fsmonitor            `git status`, `git ls-files` run by a tool      -> the program ran
 *   core.hooksPath, .git/hooks  post-index-change on `git status`             -> the program ran
 *   gpg.program               `git log` with log.showSignature=true (gitleaks) -> the program ran
 *   core.attributesFile       a diff or filter driver chosen from outside the tree -> the program ran
 *   each of them with these variables                                         -> did not run
 *
 * Every value is the one git has when nothing sets the key (or, for the hooks directory, /dev/null), so
 * a checkout without such keys behaves as before. core.pager, core.editor, sequence.editor,
 * core.sshCommand, core.gitProxy, core.askPass and credential.helper did not run on any call the
 * product or gitleaks makes (measured); they are forced because the value costs nothing.
 *
 * safe.bareRepository=explicit: a git directory inside the target under a name other than `.git`
 * (`store/` holding `config` and `info/attributes` that name a filter) is found by a git run with its
 * working directory there, as a bare repository, and its configuration is read; scan-target.ts looks
 * for `.git` only, so no per-target pair names its programs. Measured 2026-11-15, git 2.52.1 (the
 * scanner image) and 2.54.0, `git status` in `store/` and in `store/refs/`: the filter ran; with this
 * pair git stops ("fatal: cannot use bare repository ... (safe.bareRepository is 'explicit')", exit 128)
 * and it did not. The same measurement with the pair, on a checkout: status, ls-files --sparse, gitleaks'
 * `log -p` options, config --get-regexp, rev-parse --git-dir/--git-common-dir, archive, a shallow clone,
 * fetch --unshallow, checkout -f --detach, a submodule, a linked worktree, and a working directory inside
 * `.git`, `.git/modules/<x>` or `.git/worktrees/<x>`: the same output and exit status as without it. A
 * target that is itself a bare layout (config, HEAD, objects/, refs/ at the top), or a `<name>.git`
 * directory inside it, is refused by every git the same way; `git config` there reads no repository
 * configuration (exit 1, git's "no such key"). No product call names a git directory (GIT_DIR and
 * --git-dir are refused below), so none needs a bare repository.
 *
 * NOT in this fixed list: diff.external, diff.<driver>.textconv, diff.<driver>.command,
 * filter.<name>.{smudge,clean,process} and hook.<name>.command. Their names are the repository's choice,
 * so no fixed list can name them; they are read from the scan target and forced per target
 * (targetGitPairs below). The product's own calls that reach them stay closed where they are built as
 * well: gitleaks.ts (`--no-textconv --no-ext-diff`), scorecard.ts (the filters of `git archive`).
 */
export const GIT_FORCED_ENV_CONFIG: ReadonlyArray<readonly [string, string]> = Object.freeze([
  ['core.hooksPath', '/dev/null'],
  ['core.fsmonitor', ''],
  ['core.attributesFile', '/dev/null'],
  ['gpg.program', 'gpg'],
  ['gpg.openpgp.program', 'gpg'],
  ['gpg.ssh.program', 'ssh-keygen'],
  ['gpg.x509.program', 'gpgsm'],
  ['log.showSignature', 'false'],
  ['core.pager', 'cat'],
  ['core.editor', 'true'],
  ['sequence.editor', 'true'],
  ['core.sshCommand', 'ssh'],
  ['core.gitProxy', ''],
  ['core.askPass', ''],
  ['credential.helper', ''],
  ['safe.bareRepository', 'explicit'],
] as const);

/** More forced pairs than any real checkout needs; past it nothing is set and the caller is told. */
export const MAX_TARGET_GIT_PAIRS = 800;
/**
 * The most environment the target's pairs may take, counted as `targetGitPairsEnvBytes` does. Each key
 * under MAX_TARGET_GIT_KEY_BYTES and the count under MAX_TARGET_GIT_PAIRS still allowed 130 filters with
 * 4000-byte names: 2,112,063 bytes in every start's environment. Measured 2026-11-15 in the scanner
 * image (node spawning a program): a start fails with E2BIG past 2,085,680 bytes of 4000-byte strings
 * and past 1,812,974 bytes of 40-byte strings, and that limit is shared with the program's arguments
 * (an adapter's list of files). 256 KiB leaves the rest of it; 800 pairs of the kind a real checkout
 * has (an LFS filter: four pairs of about 80 bytes) take under 70 KiB.
 */
export const MAX_TARGET_GIT_ENV_BYTES = 256 * 1024;
/** Index digits counted per variable name: the count is at most 999 (caller) + the forced pairs, under 10,000. */
const ENV_INDEX_DIGITS = 4;
/** One environment string's cost besides its text: the NUL that ends it and the pointer to it. */
const ENV_STRING_OVERHEAD = 1 + 8;

/**
 * The bytes `pairs` add to a start's environment: per pair the strings `GIT_CONFIG_KEY_<n>=<key>` and
 * `GIT_CONFIG_VALUE_<n>=<value>`, each with a 4-digit index, its NUL and its pointer.
 */
export function targetGitPairsEnvBytes(pairs: ReadonlyArray<readonly [string, string]>): number {
  const fixed = 'GIT_CONFIG_KEY_='.length + 'GIT_CONFIG_VALUE_='.length + 2 * (ENV_INDEX_DIGITS + ENV_STRING_OVERHEAD);
  return pairs.reduce((n, [key, value]) => n + fixed + Buffer.byteLength(key) + Buffer.byteLength(value), 0);
}
/**
 * The longest key that is forced. git accepts a 140,000-byte filter name, and one environment string
 * over 128 KiB makes every start fail with E2BIG (measured in the scanner image): a longer key is
 * refused here, so the scan stops with its reason instead of every tool failing to start.
 */
export const MAX_TARGET_GIT_KEY_BYTES = 4096;
/**
 * The two programs the forced values name, by absolute path: a tool that puts a directory of the scan
 * target first on its own PATH would otherwise have git run the target's `cat` (measured, git 2.52.1).
 * Both are in the scanner image (busybox). Where `/bin/false` does not exist git still stops with
 * "cannot run", which is the same outcome: no program of the repository, a failed diff.
 */
const GIT_NEUTRAL_CAT = '/bin/cat';
const GIT_NEUTRAL_FAIL = '/bin/false';

/**
 * The pairs that switch off the programs a checkout's git configuration names under names of its own
 * choosing. `keys` are configuration keys as `git config --name-only` prints them (section and variable
 * in lower case, the subsection as written).
 *
 * Measured 2026-11-15 with git 2.54.0 and 2.52.1 (the scanner image), on checkouts whose "program" only
 * creates a marker file, with git run the way a tool runs it (no `-c`, the environment only):
 *
 *   filter.<name>.clean, .process      `git status`, `git diff`   -> the program ran
 *     with clean, smudge and process empty and required=false     -> did not run; same output, exit 0
 *   diff.<driver>.textconv             `git diff`                 -> the program ran
 *     with textconv=cat                                           -> did not run; the diff is byte for
 *                                                                    byte that of a checkout without it
 *   diff.<driver>.command, diff.external   `git diff`             -> the program ran
 *     with the value `false`                                      -> did not run; git stops with
 *                                                                    "external diff died" (exit 128)
 *   hook.<name>.command + hook.<name>.event=post-index-change (git 2.54.0; core.hooksPath does not
 *     reach these)                     `git status`               -> the program ran
 *     with hook.<name>.enabled=false, or an empty event           -> did not run (2.52.1 has no such
 *                                                                    hooks and ignores the keys)
 *
 * An external diff has no value that leaves git's output unchanged (`true` gives an empty diff with
 * exit 0, which would read as "no change"), so its value is the one that fails: a tool whose own
 * `git diff` meets it gets an error, not the repository's program and not a silent empty answer.
 *
 *   pager.<command>=<program>          `git log` on a terminal    -> the program ran (the forced
 *     core.pager does not outrank it); with pager.<command>=false: git's "do not page" (not measured
 *     under a terminal with the pair; `false` is git's documented boolean form of the key)
 *
 * Every value is a constant; no value comes from the checkout. A name with a line break (git itself
 * rejects it as a key), or longer than MAX_TARGET_GIT_KEY_BYTES, is refused.
 */
export function neutralGitPairsFor(keys: readonly string[]): Array<readonly [string, string]> {
  const pairs = new Map<string, string>();
  for (const key of keys) {
    if (typeof key !== 'string' || /[\n\r\0]/.test(key)) throw new Error('a git configuration key of the scan target contains a line break; it cannot be switched off');
    if (Buffer.byteLength(key) > MAX_TARGET_GIT_KEY_BYTES) throw new Error(`a git configuration key of the scan target is longer than ${MAX_TARGET_GIT_KEY_BYTES} bytes; it cannot be switched off`);
    const first = key.indexOf('.');
    const last = key.lastIndexOf('.');
    if (first < 0) continue;
    const section = lower(key.slice(0, first));
    const variable = lower(key.slice(last + 1));
    const name = last > first ? key.slice(first + 1, last) : null;
    if (section === 'filter' && name !== null && ['clean', 'smudge', 'process', 'required'].includes(variable)) {
      for (const v of ['clean', 'smudge', 'process']) pairs.set(`filter.${name}.${v}`, '');
      pairs.set(`filter.${name}.required`, 'false');
    } else if (section === 'diff' && name === null && variable === 'external') {
      pairs.set('diff.external', GIT_NEUTRAL_FAIL);
    } else if (section === 'diff' && name !== null && variable === 'textconv') {
      pairs.set(`diff.${name}.textconv`, GIT_NEUTRAL_CAT);
    } else if (section === 'diff' && name !== null && variable === 'command') {
      pairs.set(`diff.${name}.command`, GIT_NEUTRAL_FAIL);
    } else if (section === 'pager' && name === null) {
      // `pager.<command>` has two parts; its value may be a program. `false` is "do not page".
      pairs.set(`pager.${variable}`, 'false');
    } else if (section === 'hook' && name !== null) {
      pairs.set(`hook.${name}.enabled`, 'false');
      pairs.set(`hook.${name}.event`, '');
    }
  }
  return [...pairs.entries()];
}

/** Process-wide, like the refusal record: one list however often a test runner re-instantiates this module. */
const TARGET_GIT_SYMBOL = Symbol.for('codehardener.chokepoint.target-git-pairs');
function targetGitPairs(): ReadonlyArray<readonly [string, string]> {
  return (G[TARGET_GIT_SYMBOL] as ReadonlyArray<readonly [string, string]> | undefined) ?? [];
}

/**
 * Tell the chokepoint which program-naming keys the current scan target's git configuration holds
 * (scan-target.ts reads them: `readTargetGitProgramKeys`). From then on every start also gets the pairs
 * of `neutralGitPairsFor(keys)`, after the fixed ones. One scan at a time owns the scan target
 * (scan-target-lock.ts), so one list is held, replaced by the next call. Returns how many pairs are set.
 *
 * Throws, leaving the previous list in place, when the keys need more than MAX_TARGET_GIT_PAIRS pairs
 * or more than MAX_TARGET_GIT_ENV_BYTES of environment: a refused list is never put in force, so it cannot
 * make the starts of this scan or of a later one fail (the next scan's clone runs before it reads its
 * own target). The caller (pipeline.ts) stops the scan with the message.
 */
export function setScanTargetGitPrograms(keys: readonly string[]): number {
  const pairs = neutralGitPairsFor(keys);
  if (pairs.length > MAX_TARGET_GIT_PAIRS) {
    throw new Error(`the scan target's git configuration names so many programs that switching them off takes ${pairs.length} settings (more than ${MAX_TARGET_GIT_PAIRS}); none was switched off`);
  }
  const bytes = targetGitPairsEnvBytes(pairs);
  if (bytes > MAX_TARGET_GIT_ENV_BYTES) {
    throw new Error(`the scan target's git configuration names programs whose names are so long that switching them off takes ${bytes} bytes of the environment of every tool (more than ${MAX_TARGET_GIT_ENV_BYTES}; past about 2 MB no tool can start); none was switched off`);
  }
  G[TARGET_GIT_SYMBOL] = Object.freeze(pairs.map((p) => Object.freeze([p[0], p[1]] as const)));
  return pairs.length;
}

// ─── Per-tool argument rules ─────────────────────────────────────────────────

const lower = (s: string) => s.toLowerCase();

/** `git -c key=value` (and GIT_CONFIG_KEY/VALUE): keys that run a program or load a configuration. */
function gitConfigOk(adapter: string, program: string, kv: string): void {
  const eq = kv.indexOf('=');
  const key = lower(eq < 0 ? kv : kv.slice(0, eq));
  const value = eq < 0 ? '' : kv.slice(eq + 1);
  if (key === 'core.hookspath' && value === '/dev/null') return;
  if (key === 'core.fsmonitor' && value === '') return;
  if (key === 'protocol.ext.allow' && value === 'never') return;
  // An EMPTY helper list disables every credential helper: safe.
  if (key === 'credential.helper' && value === '') return;
  // A content filter switched OFF by name (scorecard.ts, for `git archive`): an empty command is no filter,
  // and `required=false` lets the content through unfiltered. The name is a plain word.
  if (/^filter\.[a-z0-9_.-]+\.(smudge|clean|process)$/.test(key) && value === '') return;
  if (/^filter\.[a-z0-9_.-]+\.required$/.test(key) && value === 'false') return;
  const exact = ['core.hookspath', 'core.fsmonitor', 'core.sshcommand', 'core.pager', 'core.editor', 'core.askpass', 'core.gitproxy',
    'diff.external', 'protocol.ext.allow', 'protocol.file.allow', 'sequence.editor', 'gpg.program', 'uploadpack.packobjectshook',
    'core.worktree', 'init.templatedir', 'safe.directory', 'safe.barerepository'];
  // By section (aliases, filters, includes, URL rewrites, per-command pagers, submodule update commands) and by the
  // last name segment: anything that names a command, helper, driver, hook, editor, pager, filter, proxy or pack program.
  const lastSeg = key.slice(key.lastIndexOf('.') + 1);
  if (exact.includes(key) || /^(alias|filter|include|includeif|url|pager|submodule)\./.test(key)
    || /(command|cmd|helper|driver|textconv|program|hook|editor|pager|filter|proxy|uploadpack|receivepack|askpass)$/.test(lastSeg)) {
    refuse(adapter, program, `git config ${key} is not allowed (it can run a program or load a configuration)`);
  }
}

/** Forced on every git call, also the two that talk to a remote. */
const GIT_FORCED_TRANSPORT: readonly string[] = Object.freeze(['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=', '-c', 'protocol.ext.allow=never']);
/** The subcommands that are given a remote by the product (scan-target.ts, repository.service.ts): the only ones a transport is left to. */
const GIT_TRANSPORT_SUBCOMMANDS: ReadonlySet<string> = Object.freeze(new Set(['clone', 'fetch']));
/**
 * git's safe values, forced LAST among the global options (git applies the last -c of a key, and -c
 * outranks the checkout's own .git/config).
 *
 * Every subcommand other than clone and fetch also gets every transport switched off. This does not
 * depend on git honouring GIT_NO_LAZY_FETCH (git 2.45+): whatever makes a local read reach for a remote,
 * git stops at "transport 'file' not allowed" before it starts the remote's command (measured, git 2.52.1
 * and 2.54.0, with `remote.<name>.uploadpack` on a path remote and with `core.sshCommand` on an ssh remote).
 * Each protocol is named because a repository's `protocol.<name>.allow=always` outranks the generic
 * `protocol.allow=never` (measured: the generic key alone did not stop it), and a key given here outranks
 * the repository's.
 */
export const GIT_FORCED: readonly string[] = Object.freeze([
  ...GIT_FORCED_TRANSPORT,
  '-c', 'protocol.allow=never',
  ...['file', 'ssh', 'git', 'http', 'https', 'ftp', 'ftps'].flatMap((proto) => ['-c', `protocol.${proto}.allow=never`]),
]);

function gitArgs(adapter: string, program: string, args: readonly string[]): string[] {
  const globals: string[] = [];
  let i = 0;
  for (; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('-')) break;
    if (a === '-c') { gitConfigOk(adapter, program, args[i + 1] ?? ''); globals.push(a, args[++i]); continue; }
    if (a.startsWith('-c') && a.length > 2) { gitConfigOk(adapter, program, a.slice(2)); globals.push(a); continue; }
    if (a === '-C') { globals.push(a, args[++i]); continue; }
    if (/^--(exec-path|config-env|git-dir|work-tree|namespace|super-prefix)/.test(a) || a === '-P' || a === '--paginate' || a === '-p') {
      refuse(adapter, program, `git option ${a} is not allowed`);
    }
    globals.push(a);
  }
  const rest = args.slice(i);
  const sub = rest[0];
  let options = true;
  for (let j = 1; j < rest.length; j++) {
    const a = rest[j];
    if (/^ext::/.test(a)) refuse(adapter, program, 'git ext:: transport');
    if (!options) continue;
    if (a === '--') { options = false; continue; }
    if (a.startsWith('--')) {
      // git accepts any unambiguous abbreviation of a long option (--upload-pac): a name that is a prefix of
      // a refused option, or that a refused option is a prefix of, is refused.
      const name = a.slice(2).split('=')[0];
      if (GIT_REFUSED_LONG.some((d) => name.startsWith(d) || (name !== '' && d.startsWith(name)))) refuse(adapter, program, `git argument ${a} is not allowed`);
      continue;
    }
    if (!a.startsWith('-') || a === '-') continue;
    if (a === '-u') refuse(adapter, program, `git argument ${a} is not allowed`);
    // -c after the subcommand (clone -c, ...): the same key rule as the global -c.
    if (a === '-c') { gitConfigOk(adapter, program, rest[j + 1] ?? ''); j++; continue; }
    if (a.startsWith('-c')) { gitConfigOk(adapter, program, a.slice(2)); continue; }
    // Short options that run a program: rebase/difftool/mergetool -x <cmd>, grep -O[<pager>] (also inside a cluster).
    if (['rebase', 'difftool', 'mergetool'].includes(sub) && /^-[A-Za-z]*x/.test(a)) refuse(adapter, program, `git ${sub} ${a} runs a command`);
    if (sub === 'grep' && /^-[A-Za-z]*O/.test(a)) refuse(adapter, program, `git grep ${a} runs a pager program`);
  }
  return [...globals, ...(GIT_TRANSPORT_SUBCOMMANDS.has(sub) ? GIT_FORCED_TRANSPORT : GIT_FORCED), ...rest];
}

/** git long options (after the subcommand) that run a program or load a configuration or template. */
const GIT_REFUSED_LONG: readonly string[] = Object.freeze(['upload-pack', 'receive-pack', 'exec', 'extcmd', 'open-files-in-pager', 'template',
  'config', 'separate-git-dir', 'ext-diff', 'textconv', 'recurse-submodules']);

function tarArgs(adapter: string, program: string, args: readonly string[]): void {
  for (const a of args) {
    if (/^--(use-compress-program|to-command|checkpoint-action|info-script|new-volume-script|rsh-command|rmt-command|index-file)/.test(a)) refuse(adapter, program, `tar ${a} runs a program`);
    if (/^-[A-Za-z]*[IF]/.test(a) && !a.startsWith('--')) refuse(adapter, program, `tar ${a} runs a program (-I / -F)`);
  }
}

function findArgs(adapter: string, program: string, args: readonly string[]): void {
  for (const a of args) {
    if (['-exec', '-execdir', '-ok', '-okdir', '-delete', '-fprint', '-fprint0', '-fprintf', '-fls'].includes(a)) refuse(adapter, program, `find ${a}`);
  }
}

function curlArgs(adapter: string, program: string, args: readonly string[]): void {
  for (const a of args) {
    if (a === '-K' || a.startsWith('--config') || a.startsWith('-K')) refuse(adapter, program, 'curl config file');
    const m = a.match(/^([a-z]+):\/\//i);
    if (m && !/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/i.test(a)) refuse(adapter, program, 'curl only requests 127.0.0.1/localhost');
  }
}

/** docker: only these subcommands, and `run` only with the isolation flags and a reviewed scanner image. */
function dockerArgs(adapter: string, program: string, args: readonly string[]): void {
  const sub = args[0];
  const id = (s: string | undefined) => typeof s === 'string' && (/^ch-scan-[A-Za-z0-9-]+$/.test(s) || /^[0-9a-f]{12,64}$/.test(s));
  if (sub === 'info' || sub === 'version') {
    if (args.slice(1).some((a) => a !== '--format' && !a.startsWith('{{'))) refuse(adapter, program, 'docker info: only --format');
    return;
  }
  if (sub === 'ps') {
    if (!args.includes('name=ch-scan-')) refuse(adapter, program, 'docker ps only for ch-scan- containers');
    return;
  }
  if (sub === 'kill' || sub === 'inspect') {
    const last = args[args.length - 1];
    if (!id(last) || args.slice(1, -1).some((a) => a !== '--format' && !a.startsWith('{{'))) refuse(adapter, program, `docker ${sub}: a ch-scan- container only`);
    return;
  }
  if (sub !== 'run') refuse(adapter, program, `docker ${String(sub)} is not reviewed`);
  for (const need of ['--rm', '--init']) if (!args.includes(need)) refuse(adapter, program, `docker run without ${need}`);
  const pair = (flag: string, value: string) => args.some((a, i) => a === flag && args[i + 1] === value);
  if (!pair('--cap-drop', 'ALL')) refuse(adapter, program, 'docker run without --cap-drop ALL');
  if (!pair('--security-opt', 'no-new-privileges:true')) refuse(adapter, program, 'docker run without no-new-privileges');
  if (!args.includes('--pids-limit')) refuse(adapter, program, 'docker run without --pids-limit');
  const VALUED = new Set(['--name', '--memory', '--cpus', '--pids-limit', '--security-opt', '--cap-drop', '--tmpfs', '--network', '--runtime', '-v', '-e']);
  let i = 1;
  for (; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('-')) break;
    if (['--rm', '--init', '--read-only'].includes(a)) continue;
    if (!VALUED.has(a)) refuse(adapter, program, `docker run ${a} is not reviewed`);
    const v = args[++i] ?? '';
    if (a === '--security-opt' && v !== 'no-new-privileges:true') refuse(adapter, program, `docker run --security-opt ${v}`);
    if (a === '--cap-drop' && v !== 'ALL') refuse(adapter, program, `docker run --cap-drop ${v}`);
    if (a === '--network' && v !== 'none') refuse(adapter, program, `docker run --network ${v}`);
    if (a === '--runtime' && v !== 'runsc') refuse(adapter, program, `docker run --runtime ${v}`);
    if (a === '--tmpfs' && !/^\/tmp:[a-z0-9=,]*noexec/.test(v)) refuse(adapter, program, `docker run --tmpfs ${v}`);
    if (a === '-v') {
      const [host, dest, mode] = v.split(':');
      if (!host || !dest || !path.isAbsolute(host) || real(host) === '/' || /docker\.sock|^\/(proc|sys|etc|root|var\/run|run|dev)(\/|$)/.test(real(host))) refuse(adapter, program, `docker run -v ${host}`);
      if (!(mode === 'ro' || (dest === '/scan/output' && mode === 'rw'))) refuse(adapter, program, `docker run -v ${dest}:${mode} (read-only, except /scan/output)`);
    }
  }
  const image = args[i];
  if (!image || !IMAGES.includes(image)) refuse(adapter, program, `docker run image ${String(image)} is not a reviewed scanner image`);
}

/** `timeout [opts] DURATION program args...`: the wrapped program is checked as a program of its own. */
function timeoutInner(args: readonly string[]): { program: string; args: string[] } | null {
  let i = 0;
  while (i < args.length && args[i].startsWith('-')) {
    if (args[i] === '-s' || args[i] === '-k' || args[i] === '--signal' || args[i] === '--kill-after') i += 2; else i += 1;
  }
  i += 1; // duration
  if (i >= args.length) return null;
  return { program: args[i], args: args.slice(i + 1) };
}

/** Python code / node code given with -c / -e: no exec primitive in it. */
const CODE_PRIMITIVES = /(?<![.\w])(exec|eval|compile|__import__|execfile)\s*\(|\b(subprocess|importlib|runpy|pty|ctypes|multiprocessing)\b|\bos\s*\.\s*(system|popen|exec\w*|spawn\w*|fork\w*|posix_spawn\w*)\b|child_process|worker_threads|getBuiltinModule|\brequire\s*\(/;

function interpreterArgs(adapter: string, program: string, args: readonly string[], decl: Decl): void {
  const name = path.basename(program);
  let i = 0;
  let code: string | null = null;
  let isolated = false;
  for (; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('-') || a === '-') break;
    if (a === '-I') { isolated = true; continue; }
    if (a === '-c' || a === '-e' || a === '--eval' || a === '-p' || a === '--print') { code = args[i + 1] ?? ''; break; }
    if (a === '-m' || a === '-r' || a === '--require' || a === '--import' || a === '--loader') refuse(adapter, program, `${name} ${a} loads a module`);
  }
  if (code !== null) {
    if (CODE_PRIMITIVES.test(code)) refuse(adapter, program, `${name} code carries an exec primitive`);
    if (name.startsWith('python') && !isolated) refuse(adapter, program, 'python code without -I (the cwd would be on sys.path)');
    return;
  }
  const script = args[i];
  if (script === undefined) refuse(adapter, program, `${name} with no script`);
  if (isUnderTarget(script)) refuse(adapter, program, `${name} given a script under the scan target`);
  if (decl.exception === 'zap') {
    if (!zapScript(script)) refuse(adapter, program, 'not one of ZAP\'s own packaged scan scripts');
  }
}

/** The ZAP installs under ZAP_TOOLS_DIR (resolved values, not source text). */
function zapHomes(): string[] {
  const dir = process.env.ZAP_TOOLS_DIR || '/app/tools';
  if (writable(dir)) return [];
  try {
    return realFsSync.readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name.startsWith('ZAP_')).map((e) => real(path.join(dir, e.name)));
  } catch { return []; }
}
const ZAP_SCRIPTS = Object.freeze(['zap-api-scan.py', 'zap-full-scan.py', 'zap-baseline.py']);
function zapLauncher(p: string): boolean {
  return path.isAbsolute(p) && path.basename(p) === 'zap.sh' && zapHomes().some((h) => real(p) === path.join(h, 'zap.sh'));
}
function zapScript(p: string): boolean {
  return path.isAbsolute(p) && ZAP_SCRIPTS.includes(path.basename(p)) && zapHomes().some((h) => real(p) === path.join(h, path.basename(p)));
}

const has = (args: readonly string[], a: string) => args.includes(a);
const after = (args: readonly string[], flag: string) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };

/** libyear's npm leg: its only arguments besides `--userconfig F` / `--globalconfig F` (libyear.ts libyearNpmFlags). */
const NPM_LEG_ARGS: readonly string[] = Object.freeze(['--json', '--ignore-scripts', '--git=/bin/false', '--no-audit', '--no-fund', '--update-notifier=false']);
/** checkov's default leg (checkov.ts): options that take the next argument, and flags. */
const CHECKOV_VALUED: readonly string[] = Object.freeze(['-d', '--output', '--config-file', '--framework']);
const CHECKOV_FLAGS: readonly string[] = Object.freeze(['--quiet', '--compact', '--skip-download']);

/** A neutralised tool must carry its neutralisation, with its private files outside the target. */
function neutralisedArgs(adapter: string, program: string, args: readonly string[], cwd: string | undefined, strict = false): void {
  // The loops below walk `args` by index. Only a real array is walked: an
  // object with a forged `length` (argv can carry request-derived values) would
  // otherwise make them run as long as it said (CodeQL js/loop-bound-injection).
  if (!Array.isArray(args)) return refuse(adapter, program, 'arguments are not an array');
  const name = path.basename(program);
  const privateFile = (flag: string) => {
    const v = after(args, flag);
    if (!v || isUnderTarget(v)) refuse(adapter, program, `${name} without a private ${flag} (outside the scan target)`);
  };
  // `strict`: the rules as without the opt-in (stillNeutralised asks whether a run carries its neutralisation).
  const optIn = !strict && repoCodeAllowed();
  switch (`${adapter}:${name}`) {
    case 'libyear:npm':
      if (!['install', 'outdated'].includes(args[0])) refuse(adapter, program, 'libyear npm: install/outdated only');
      // npm applies the LAST of a repeated option, and `--x=false`, `--no-x`, `--x false` all turn a flag off:
      // so every argument is one of the leg's own forms, each at most once (the neutralisation exactly once).
      for (let i = 1; i < args.length; i++) {
        const a = args[i];
        if (a === '--userconfig' || a === '--globalconfig') { i++; continue; }
        if (!NPM_LEG_ARGS.includes(a)) refuse(adapter, program, `libyear npm: ${JSON.stringify(a)} is not one of the leg's own arguments (it could undo --ignore-scripts or --git=/bin/false)`);
      }
      for (const f of [...NPM_LEG_ARGS, '--userconfig', '--globalconfig']) {
        const n = args.slice(1).filter((a) => a === f).length;
        if (n > 1) refuse(adapter, program, `libyear npm: ${f} given ${n} times (npm applies the last)`);
      }
      for (const f of ['--ignore-scripts', '--git=/bin/false']) if (!has(args, f)) refuse(adapter, program, `libyear npm without ${f}`);
      privateFile('--userconfig'); privateFile('--globalconfig');
      if (after(args, '--userconfig') === after(args, '--globalconfig')) refuse(adapter, program, 'libyear npm: one file for the user and global config');
      if (!cwd || isUnderTarget(cwd)) refuse(adapter, program, 'libyear npm runs in a private copy of the manifests, never in the target');
      return;
    case 'jscpd:jscpd':
      privateFile('--config');
      if (args.some((a) => a.startsWith('--store') || a.startsWith('--reporters-options'))) refuse(adapter, program, 'jscpd --store loads a module');
      if (cwd && isUnderTarget(cwd)) refuse(adapter, program, 'jscpd runs from a private directory');
      return;
    case 'opa:opa':
      if (args[0] === 'check' || args[0] === 'test' || args[0] === 'eval') privateFile('--capabilities');
      return;
    case 'oxlint:oxlint':
      if (!optIn) { privateFile('-c'); if (!has(args, '--disable-nested-config')) refuse(adapter, program, 'oxlint without --disable-nested-config'); }
      return;
    case 'vale:vale':
      if (!optIn && !has(args, '--no-global')) refuse(adapter, program, 'vale without --no-global');
      if (!optIn) privateFile('--config');
      return;
    case 'poutine:poutine':
      privateFile('--config');
      if (!cwd || isUnderTarget(cwd)) refuse(adapter, program, 'poutine runs from a private cwd');
      return;
    case 'spectral:spectral':
      if (args[0] === 'lint') { privateFile('--ruleset'); privateFile('--resolver'); }
      return;
    case 'checkov:checkov': {
      // checkov reads a .checkov.yaml/.checkov.yml from the directory it scans; external-checks-dir imports Python from it.
      // Its parser takes `--opt=value`, `-dVALUE`, abbreviations (--external-checks-d) and repeated options:
      // so every argument is one of the adapter's own forms, each option at most once and -d exactly once.
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (CHECKOV_VALUED.includes(a)) { i++; continue; }
        if (!CHECKOV_FLAGS.includes(a)) refuse(adapter, program, `checkov argument ${JSON.stringify(a)} is not one of the adapter's own (a joined, abbreviated or other option can load repository checks)`);
      }
      for (const f of [...CHECKOV_VALUED, ...CHECKOV_FLAGS]) {
        if (args.filter((a) => a === f).length > 1) refuse(adapter, program, `checkov ${f} given more than once`);
      }
      const dir = after(args, '-d');
      if (!dir) refuse(adapter, program, 'checkov without -d');
      if (['.checkov.yaml', '.checkov.yml'].some((f) => realFsSync.existsSync(path.join(dir, f)))) {
        refuse(adapter, program, 'checkov on a directory with its own .checkov.yaml/.yml (repository checks) without the opt-in');
      }
      if (args.some((a) => /^--external-checks-(dir|git)\b/.test(a))) refuse(adapter, program, 'checkov --external-checks-* loads checks');
      if (has(args, '--config-file')) privateFile('--config-file');
      if (!has(args, '--skip-download')) refuse(adapter, program, 'checkov without --skip-download');
      return;
    }
    case 'pa11y:pa11y': {
      // pa11y loads its --config (JSON or JS), a --reporter and a --runner by name with require().
      privateFile('--config');
      const reporter = after(args, '--reporter');
      if (reporter !== undefined && reporter !== 'json') refuse(adapter, program, 'pa11y --reporter other than json');
      if (args.some((a) => a === '--runner' || a.startsWith('--runner=') || a.startsWith('--reporter=') || a.startsWith('--config='))) {
        refuse(adapter, program, 'pa11y --runner, or a joined --reporter=/--config=');
      }
      if (cwd && isUnderTarget(cwd)) refuse(adapter, program, 'pa11y runs from a private cwd');
      return;
    }
    case 'eslint-security:node':
    case 'giskard:python3':
      return; // interpreterArgs: the script (eslint) / -I -c code (giskard)
    default:
      return;
  }
}

// ─── The program check ───────────────────────────────────────────────────────

interface Checked { file: string; args: string[]; bare: boolean; /** Repository code: runs in the repo-runner, never here. */ remote: boolean }

/** True when this run of a neutralised tool carries its neutralisation in full (the rules of a run without the opt-in). */
function stillNeutralised(adapter: string, program: string, args: readonly string[], cwd: string | undefined): boolean {
  PROBING.depth++;
  try {
    neutralisedArgs(adapter, program, args, cwd, true);
    return true;
  } catch (e) {
    if (e instanceof ProbeMiss) return false;
    throw e;
  } finally {
    PROBING.depth--;
  }
}

function checkProgram(adapter: string, program: string, args: readonly string[], cwd: string | undefined, depth = 0): Checked {
  if (typeof program !== 'string' || program === '' || program.includes('\0')) refuse(adapter, String(program), 'no program');
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string' || a.includes('\0'))) refuse(adapter, program, 'args must be strings');
  const test = TEST_ADAPTERS.get(adapter);
  const decl = own(DECLS, adapter);
  if (!decl && !test) refuse(adapter, program, 'unrecognised adapter id');
  const bare = !program.includes('/');
  if (!bare && !path.isAbsolute(program)) refuse(adapter, program, 'a relative path');
  if (bare && !/^[A-Za-z0-9._+-]+$/.test(program)) refuse(adapter, program, 'not a program name');
  // Where it really is: on the trusted PATH (a bare name) or the path itself, through symlinks.
  const resolved = bare ? resolveOnTrustedPath(program) : program;
  const where = resolved === null ? null : real(resolved);
  const anyRoot = test?.anyRoot === true;
  if (!anyRoot && ((!bare && writable(program)) || (where !== null && writable(where)))) {
    refuse(adapter, program, `resolves under the scan target or a writable directory (${where ?? program})`);
  }
  if (test) {
    if (test.programs !== '*' && !test.programs.includes(program)) refuse(adapter, program, 'not declared for this test adapter');
    return { file: program, args: [...args], bare, remote: false };
  }
  const d = decl!;
  const name = path.basename(program);
  const optIn = repoCodeAllowed();
  const zapLaunch = d.exception === 'zap' && !bare && zapLauncher(program);
  if (!d.programs.includes(program) && !zapLaunch) refuse(adapter, program, 'not one of the adapter\'s declared programs');
  const safe = own(SAFE, program);
  const safeHere = safe !== undefined && (!safe.onlyIn || safe.onlyIn.includes(`${adapter}.ts`));
  const neutralTool = (d.tools ?? []).includes(program);
  const neutralLeg = (d.alsoNeutralised?.programs ?? []).includes(program);
  const optInLeg = (d.optInNeutralised?.programs ?? []).includes(program);
  const reviewedInterp = (d.interpreters ?? []).some((x) => x.program === program);
  let remote = false;
  if (d.kind === 'gated') {
    if (!optIn) {
      if (neutralLeg) neutralisedArgs(adapter, program, args, cwd);
      else if (!safeHere) refuse(adapter, program, 'a gated adapter without the opt-in (CODEHARDENER_RUN_REPO_CODE=1) and a repo-runner session for the scan');
    } else {
      if (optInLeg) neutralisedArgs(adapter, program, args, cwd);
      // Repository code: everything but a read-only reviewed tool and a leg that still carries its neutralisation.
      remote = !safeHere && !(neutralLeg && stillNeutralised(adapter, program, args, cwd));
    }
  } else {
    if (!(safeHere || neutralTool || reviewedInterp || zapLaunch)) refuse(adapter, program, 'not a reviewed-safe program here');
    if ((RISKY.has(name) || SHELLS.has(name)) && !(neutralTool || reviewedInterp)) refuse(adapter, program, 'a shell, interpreter, package manager or build tool outside a gated adapter');
    if (INTERPRETERS.has(name)) interpreterArgs(adapter, program, args, d);
    if (neutralTool) {
      neutralisedArgs(adapter, program, args, cwd);
      // oxlint and vale load the repository's own config with the opt-in: that run is repository code.
      remote = optIn && !stillNeutralised(adapter, program, args, cwd);
    }
  }
  let outArgs = [...args];
  if (name === 'git') outArgs = gitArgs(adapter, program, args);
  if (name === 'tar') tarArgs(adapter, program, args);
  if (name === 'find') findArgs(adapter, program, args);
  if (name === 'curl') curlArgs(adapter, program, args);
  if (name === 'docker') dockerArgs(adapter, program, args);
  if (name === 'timeout') {
    if (depth > 0) refuse(adapter, program, 'nested timeout');
    const inner = timeoutInner(args);
    if (!inner) refuse(adapter, program, 'timeout with no program');
    const c = checkProgram(adapter, inner.program, inner.args, cwd, depth + 1);
    const at = args.length - inner.args.length - 1;
    outArgs = [...args.slice(0, at), inner.program, ...c.args];
    remote = remote || c.remote;
  }
  if (cwd !== undefined && d.kind !== 'gated' && name !== 'git' && !path.isAbsolute(cwd)) refuse(adapter, program, 'a relative cwd');
  return { file: program, args: outArgs, bare, remote };
}

/** The product's own client, which runs a step in the repo-runner (`<backend>/{src,dist}/repo-runner/client-main`). */
const REPO_CODE_CLIENT = path.join(path.resolve(SCANNERS_DIR, '..', '..'), 'repo-runner', `client-main${__filename.endsWith('.ts') ? '.ts' : '.js'}`);
const RUN_TAG = 'CODEHARDENER_RUN_TAG';

interface Gated { file: string; args: string[]; opts: Record<string | symbol, unknown>; remote: boolean }

/**
 * THE BOUNDARY. A checked start that is repository code does not happen in this container: it becomes
 * a start of the client with the step as its one argument. The client gets the runner's address and
 * key file and nothing else of the worker's environment; the step's own (checked) environment, cwd and
 * argument vector travel inside the specification. The test runner alone (repoCodeIsolationRequired)
 * starts the step where it is, for the adapter tests' fake tools.
 */
function viaRunner(adapter: string, g: Gated): Gated {
  if (!g.remote || !repoCodeIsolationRequired()) return g;
  const scan = repoCodeSessionId();
  if (scan === null) refuse(adapter, g.file, 'repository code runs only in the repo-runner, and no session is open for this scan (docs/security/repo-code-isolation.md)');
  if (g.opts.input !== undefined) refuse(adapter, g.file, 'standard input is not relayed to the repo-runner');
  const env = g.opts.env as Record<string, string>;
  const argv = [g.file, ...g.args];
  const cwd = typeof g.opts.cwd === 'string' ? path.resolve(g.opts.cwd) : '/';
  const tmp = os.tmpdir();
  // Which scratch roots cross, decided from what the adapter created, never from the step's text alone: the
  // text can carry names the scanned repository chose (a file name, an earlier step's output reused as an
  // argument), and a root taken from it would send that scanner directory to the runner or accept files into it.
  //  - the per-run home: toolEnv sets HOME last, so a caller cannot point it elsewhere. Sent, never brought back.
  //  - the roots this adapter claimed (repo-code-scratch.ts) that the step names: sent and brought back.
  // A step that names any other temporary path is refused, loudly, rather than run without it.
  const home = env.HOME;
  const homeRoot = isCleanAbsolute(home) && home.startsWith(`${tmp}/`) ? path.join(tmp, home.slice(tmp.length + 1).split('/')[0]) : null;
  const claimed = claimedRepoCodeScratch(adapter);
  const mentioned = scratchRootsOf([...argv, cwd, ...Object.values(env)], tmp);
  for (const root of mentioned) {
    if (root !== homeRoot && !claimed.includes(root)) {
      refuse(adapter, g.file, `the step names ${root}, a temporary path this adapter did not create; it is not sent to or accepted from the repo-runner`);
    }
  }
  const pullRoots = mentioned.filter((root) => root !== homeRoot && claimed.includes(root));
  const spec = {
    session: sessionIdOf(scan),
    argv,
    cwd,
    env: { ...env },
    targetRoot: SCAN_TARGET_ROOT,
    tmpRoot: tmp,
    targetOutputs: [...(own(DECLS, adapter)?.targetOutputs ?? [])],
    pushRoots: [...(homeRoot === null ? [] : [homeRoot]), ...pullRoots],
    pullRoots,
  };
  const opts: Record<string | symbol, unknown> = Object.create(null);
  for (const k of Reflect.ownKeys(g.opts)) if (k !== 'cwd' && k !== 'env') opts[k] = g.opts[k];
  opts.env = {
    PATH: toolPath(),
    [RUNNER_ADDR_ENV]: process.env[RUNNER_ADDR_ENV] ?? '',
    [RUNNER_KEY_FILE_ENV]: process.env[RUNNER_KEY_FILE_ENV] ?? '',
    ...(env[RUN_TAG] === undefined ? {} : { [RUN_TAG]: env[RUN_TAG] }),
  };
  return { file: process.execPath, args: [REPO_CODE_CLIENT, Buffer.from(JSON.stringify(spec), 'utf8').toString('base64')], opts, remote: true };
}

function gate(adapter: string, program: string, args: readonly string[], options: unknown, keys: ReadonlySet<string>): Gated {
  if (typeof adapter !== 'string' || adapter === '') refuse(String(adapter), String(program), 'no adapter id');
  checkCaller(adapter, String(program));
  const opts = checkOptions(adapter, String(program), options, keys);
  const c = checkProgram(adapter, program, args, opts.cwd as string | undefined);
  opts.env = checkEnv(adapter, program, opts.env as Record<string, unknown>, c.bare);
  return viaRunner(adapter, { file: c.file, args: c.args, opts, remote: c.remote });
}

// ─── The originals, and the lockdown ─────────────────────────────────────────

type CpModule = typeof cp;
const builtin = <T>(id: string): T => (process as unknown as { getBuiltinModule(id: string): T }).getBuiltinModule(id);
/** The real module objects (a namespace import of a CommonJS builtin can be a copy). */
const CP: CpModule = builtin<CpModule>('child_process');
const WT: typeof wt = builtin<typeof wt>('worker_threads');
const ORIGINAL = Object.freeze({
  spawn: CP.spawn, execFileSync: CP.execFileSync, Worker: WT.Worker,
});
/** In the test runner, look the primitive up at call time (a test's module mock replaces it); otherwise the saved original. */
const impl = {
  spawn: (...a: Parameters<CpModule['spawn']>) => (TEST_MODE ? cp.spawn : ORIGINAL.spawn)(...a),
  execFileSync: (file: string, args: readonly string[], o: object) => (TEST_MODE ? cp.execFileSync : ORIGINAL.execFileSync)(file, args, o),
  Worker: () => (TEST_MODE ? wt.Worker : ORIGINAL.Worker),
};

/**
 * Dependencies whose own calls of a guarded primitive are reviewed: stripe
 * (`uname -a` for its user agent), detect-libc (`getconf`/`ldd` to detect the
 * C library), pino's transport worker (thread-stream). A caller is admitted
 * only when the real path of the first frame outside node internals is inside
 * the real path of one of these packages in the application's OWN
 * node_modules (APP_NODE_MODULES/<package>), resolved once at load. A path
 * that merely contains `/node_modules/stripe/` (under /tmp, in the target)
 * is not one of them.
 */
const packageDirs = (names: readonly string[]): readonly string[] => Object.freeze(names
  .map((n) => path.join(APP_NODE_MODULES, n)).filter((d) => realFsSync.existsSync(d)).map((d) => real(d)));
const DEPENDENCY_DIRS = packageDirs(['stripe', 'detect-libc', 'thread-stream', 'pino']);
const WORKER_DEPENDENCY_DIRS = packageDirs(['thread-stream', 'pino']);
const inPackage = (file: string, dirs: readonly string[]): boolean => {
  const r = real(file);
  return dirs.some((d) => r.startsWith(`${d}${path.sep}`));
};
const LOCKDOWN = { installed: false };
/**
 * Depth of admitted starts in progress (the chokepoint's own, a reviewed dependency's). child_process's
 * functions create a ChildProcess and call its `spawn` synchronously; the guarded `ChildProcess.prototype.spawn`
 * runs only inside such a start.
 */
const ADMITTED = { depth: 0 };
function admitted<T>(f: () => T): T {
  ADMITTED.depth++;
  try { return f(); } finally { ADMITTED.depth--; }
}

function guard(id: string, original: (...a: unknown[]) => unknown, allowDeps: boolean) {
  return function guarded(this: unknown, ...a: unknown[]) {
    if (allowDeps) {
      const first = stackFiles().find((f) => !f.startsWith('node:') && !f.endsWith('/chokepoint.js') && !f.endsWith('/chokepoint.ts'));
      if (first && inPackage(first, DEPENDENCY_DIRS)) return admitted(() => original.apply(this, a));
    }
    return refuse('(lockdown)', `${id}(${typeof a[0] === 'string' ? a[0] : ''})`, 'a process primitive outside the chokepoint (startTool & co.)');
  };
}

function installLockdown(): void {
  if (LOCKDOWN.installed) return;
  const set = (o: object, k: string, v: unknown) => {
    try { Object.defineProperty(o, k, { value: v, writable: false, configurable: false, enumerable: true }); } catch { /* already locked */ }
  };
  for (const k of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'] as const) {
    set(CP, k, guard(`child_process.${k}`, CP[k] as (...a: unknown[]) => unknown, k !== 'fork'));
  }
  // The ChildProcess class: `new ChildProcess().spawn(...)` starts a process without any module function.
  const childProto = CP.ChildProcess.prototype as unknown as Record<string, unknown>;
  const protoSpawn = childProto.spawn as (...a: unknown[]) => unknown;
  set(childProto, 'spawn', function guardedChildSpawn(this: unknown, ...a: unknown[]) {
    if (ADMITTED.depth > 0) return protoSpawn.apply(this, a);
    const file = (a[0] as { file?: unknown } | undefined)?.file;
    return refuse('(lockdown)', `ChildProcess.prototype.spawn(${typeof file === 'string' ? file : ''})`, 'the ChildProcess class outside the chokepoint (startTool & co.)');
  });
  const RealWorker = WT.Worker;
  const GuardedWorker = function GuardedWorker(this: unknown, file: unknown, opts?: unknown) {
    const f = file instanceof URL ? file.pathname : String(file);
    if (inPackage(f, WORKER_DEPENDENCY_DIRS) && !(opts as { eval?: unknown } | undefined)?.eval) {
      return new RealWorker(file as string, opts as wt.WorkerOptions);
    }
    return refuse('(lockdown)', `worker_threads.Worker(${f})`, 'a worker thread outside the chokepoint');
  };
  set(WT, 'Worker', GuardedWorker);
  const CL = builtin<Record<string, unknown>>('cluster');
  set(CL, 'fork', guard('cluster.fork', CL.fork as (...a: unknown[]) => unknown, false));
  const VM = builtin<Record<string, unknown>>('vm');
  for (const k of ['runInThisContext', 'runInNewContext', 'runInContext', 'compileFunction', 'Script', 'SourceTextModule']) {
    if (k in VM) set(VM, k, guard(`vm.${k}`, VM[k] as (...a: unknown[]) => unknown, false));
  }
  const P = process as unknown as Record<string, unknown>;
  set(P, 'binding', guard('process.binding', P.binding as (...a: unknown[]) => unknown, false));
  set(P, '_linkedBinding', guard('process._linkedBinding', P._linkedBinding as (...a: unknown[]) => unknown, false));
  const dlopen = P.dlopen as (...a: unknown[]) => unknown;
  set(P, 'dlopen', function guardedDlopen(this: unknown, ...a: unknown[]) {
    const file = String(a[1] ?? '');
    if (under(real(file), [APP_NODE_MODULES])) return dlopen.apply(this, a);
    return refuse('(lockdown)', `process.dlopen(${file})`, 'a native addon outside the application\'s node_modules');
  });
  nodeModule.syncBuiltinESMExports();
  LOCKDOWN.installed = true;
}

if (!TEST_MODE) installLockdown();

// ─── The public functions ────────────────────────────────────────────────────

export interface ToolStartOptions {
  cwd?: string;
  env: Record<string, string | undefined>;
  stdio?: cp.StdioOptions;
  detached?: boolean;
  windowsHide?: boolean;
}

/** Start `program` for `adapter` (argv, no shell): the runtime allowlist, then `spawn`. */
export function startTool(adapter: string, program: string, args: readonly string[], options: ToolStartOptions): ToolChild {
  const g = gate(adapter, program, args, options, SPAWN_KEYS);
  return admitted(() => impl.spawn(g.file, g.args, g.opts as cp.SpawnOptions));
}

export interface ToolSyncOptions {
  cwd?: string;
  env: Record<string, string | undefined>;
  encoding?: BufferEncoding;
  timeout?: number;
  maxBuffer?: number;
  stdio?: cp.StdioOptions;
  input?: string;
  windowsHide?: boolean;
  killSignal?: NodeJS.Signals;
}

/** `execFileSync` for `adapter` (argv, no shell), after the runtime allowlist. Returns stdout as text. */
export function startToolSync(adapter: string, program: string, args: readonly string[], options: ToolSyncOptions): string {
  const g = gate(adapter, program, args, { encoding: 'utf-8', ...options }, SYNC_KEYS);
  return String(impl.execFileSync(g.file, g.args, g.opts as object));
}

/** The uids a sandboxed process may have: one per repo-runner session. Never 0, never the scanner's own. */
export const SANDBOX_UID_MIN = 20000;
export const SANDBOX_UID_MAX = 20999;

export interface SandboxedStartOptions {
  uid: number;
  gid: number;
  cwd: string;
  env: Record<string, string>;
  stdio: cp.StdioOptions;
}

/**
 * The repo-runner agent's start (repo-runner/repo-runner-agent.ts): ANY program, but only as an
 * unprivileged session uid, in its own process group, with exactly the environment given. This is the
 * other side of the boundary: what the scanner refuses to start here is started there, as a user that
 * owns nothing. Refused unless the caller is the agent's own file, the uid and gid are in the session
 * range (so never root, never the agent's or the scanner's user), and this process is root, which
 * the scanner worker never is (it could not change uid anyway): so no scan can reach this function.
 */
export function startSandboxed(adapter: string, program: string, args: readonly string[], options: SandboxedStartOptions): ToolChild {
  checkCaller(adapter, String(program));
  const d = own(DECLS, adapter);
  if (!d || !d.sandbox) refuse(String(adapter), String(program), 'this adapter may not start a sandboxed process');
  if (typeof program !== 'string' || program === '' || program.includes('\0')) refuse(adapter, String(program), 'no program');
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string' || a.includes('\0'))) refuse(adapter, program, 'args must be strings');
  if (options === null || typeof options !== 'object') refuse(adapter, program, 'no options');
  const { uid, gid, cwd, env, stdio } = options;
  for (const id of [uid, gid]) {
    if (!Number.isInteger(id) || id < SANDBOX_UID_MIN || id > SANDBOX_UID_MAX) refuse(adapter, program, `uid/gid ${String(id)} is not a session id (${SANDBOX_UID_MIN} to ${SANDBOX_UID_MAX})`);
  }
  if (typeof cwd !== 'string' || !path.isAbsolute(cwd)) refuse(adapter, program, 'cwd must be an absolute path');
  if (env === null || typeof env !== 'object' || Object.values(env).some((v) => typeof v !== 'string')) refuse(adapter, program, 'env must be strings');
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
    refuse(adapter, program, 'only the repo-runner agent, as root in its own container, starts sandboxed processes');
  }
  return admitted(() => impl.spawn(program, [...args], { uid, gid, cwd, env: { ...env }, stdio, detached: true, shell: false }));
}

export interface ToolThreadOptions { workerData?: unknown }

/** A worker_threads Worker for `adapter`; only the declared worker file (a value check), no eval, no loader flags but tsx under tsx. */
/**
 * Start the grep worker thread. `worker` is a NAME, never a path: the only one is `llm-grep-worker`, resolved
 * here to the file next to this module's directory with this module's own extension (`.js` in a built image;
 * `.ts` under the test runner, which also needs `--import tsx` to resolve the worker's `.js` import specifiers:
 * a devDependency, so unreachable in an image). Nothing the caller passes chooses the file or the flags.
 */
export function startToolThread(adapter: string, worker: string, options: ToolThreadOptions = {}): ToolThread {
  checkCaller(adapter, worker);
  const d = own(DECLS, adapter);
  if (!d || !d.thread || d.exception !== 'llm-grep-worker') refuse(adapter, worker, 'this adapter may not start a worker thread');
  if (worker !== 'llm-grep-worker' || !d.programs.includes(worker)) refuse(adapter, worker, 'not the llm-grep worker');
  if (options === null || typeof options !== 'object' || Reflect.ownKeys(options).some((k) => k !== 'workerData')) {
    refuse(adapter, worker, 'worker option not allowed (eval, env, execArgv, resourceLimits, ...)');
  }
  const ts = __filename.endsWith('.ts');
  const file = path.join(SCANNERS_DIR, `llm-grep-worker${ts ? '.ts' : '.js'}`);
  const W = impl.Worker();
  return new W(file, ts ? { workerData: options.workerData, execArgv: ['--import', 'tsx'] } : { workerData: options.workerData });
}

/** The worker side of startToolThread: its port and data. */
export function threadChannel(): { port: wt.MessagePort | null; data: unknown } {
  return { port: (TEST_MODE ? wt : WT).parentPort, data: (TEST_MODE ? wt : WT).workerData };
}

/** A bullmq Worker whose processor is an in-process function (a sandboxed processor FILE forks a child that runs it: refused). */
export function startQueueWorker<T>(adapter: string, queue: string, processor: Processor<T>, options: WorkerOptions): ToolQueueWorker<T> {
  checkCaller(adapter, `bullmq:${queue}`);
  const d = own(DECLS, adapter);
  if (!d || !d.queue) refuse(adapter, `bullmq:${queue}`, 'this adapter may not start a queue worker');
  if (typeof processor !== 'function') refuse(adapter, `bullmq:${queue}`, 'a sandboxed (file) processor');
  if ((options as { useWorkerThreads?: unknown }).useWorkerThreads) refuse(adapter, `bullmq:${queue}`, 'useWorkerThreads');
  return new BullWorker<T>(queue, processor, options);
}
