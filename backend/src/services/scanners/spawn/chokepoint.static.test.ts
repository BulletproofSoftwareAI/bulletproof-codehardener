/**
 * THE STATIC RULE for the spawn chokepoint (spawn/chokepoint.ts): fail-closed
 * and deliberately simple. It does not try to work out WHAT a file starts
 * (that is the chokepoint's runtime allowlist, checked on every call); it
 * fails if any shipped file other than the chokepoint so much as NAMES a
 * process-starting or code-evaluating primitive.
 *
 * Files checked: every .ts/.js/.mjs/.cjs file under backend/src, recursively,
 * except test files (*.test.ts, *.spec.ts) and __fixtures__/ (the test checks
 * that this is exactly what tsconfig.json leaves out of the build, so nothing
 * excluded here ships), plus every script file in a directory the backend or
 * scanner Dockerfile COPYs into an image.
 *
 * A file fails when it:
 *  1. names a primitive as an identifier, a member, a property key, a
 *     binding, an import/export name or an element-access key (DENY_NAMES);
 *  2. holds a string literal, template text, or a string BUILT from literals
 *     (`'child_' + 'process'`, `['ev', 'al'].join('')`, String.fromCharCode,
 *     `.concat`) that is a primitive's name or contains a module name of one
 *     (DENY_NAMES exactly, DENY_SUBSTRINGS anywhere);
 *  3. imports, requires or dynamically imports a primitive module
 *     (child_process, worker_threads, cluster, vm, module, inspector, repl,
 *     or a spawning package), or calls require()/import() with anything but
 *     a string literal;
 *  4. looks something up on globalThis/global/process with a key that is not
 *     a literal (`globalThis[x]`, `process[k]`);
 *  5. imports from the chokepoint anything but its public functions and types
 *     (no `__testOnly`, no namespace or default import, no re-export);
 * and backend/package.json fails when it lists a spawning package.
 *
 * No file is excepted. A file that needs a primitive is refactored onto the
 * chokepoint; what genuinely cannot be goes INTO the chokepoint.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const BACKEND = path.resolve(__dirname, '..', '..', '..', '..');
const SRC = path.join(BACKEND, 'src');
const CHOKEPOINT = path.join(SRC, 'services', 'scanners', 'spawn', 'chokepoint.ts');

/** Names that start a process or evaluate code (or reach a primitive that does). */
const DENY_NAMES = new Set([
  // child_process and its functions
  'child_process', 'execFile', 'execFileSync', 'execSync', 'spawnSync', 'spawn', 'fork', 'ChildProcess',
  // worker_threads, cluster, vm, the bullmq Worker (a file-path processor forks a child)
  'worker_threads', 'Worker', 'cluster', 'runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction', 'Script',
  'createContext', 'SourceTextModule', 'SyntheticModule',
  // native bindings and module loading
  'binding', '_linkedBinding', 'dlopen', 'getBuiltinModule', 'createRequire', 'mainModule', '_load', 'Module',
  // evaluation
  'eval', 'Function', 'AsyncFunction', 'GeneratorFunction', 'AsyncGeneratorFunction', 'constructor', '__proto__',
  // reaching the above without naming them: the global object
  'globalThis', 'global',
  // spawning libraries
  'execa', 'execaSync', 'execaCommand', 'execaNode', 'shelljs', 'crossSpawn',
]);
/** Text that names a primitive module or spawning package anywhere inside a string. */
const DENY_SUBSTRINGS = [
  'child_process', 'worker_threads', 'getBuiltinModule', 'process.binding', '_linkedBinding', 'dlopen', 'execFileSync',
  'spawnSync', 'execSync', 'node:vm', 'node:cluster', 'node:module', 'node:inspector', 'node:repl', 'createRequire',
];
/** Module specifiers that are primitives (compared after stripping `node:`). */
const DENY_MODULES = new Set(['child_process', 'worker_threads', 'cluster', 'vm', 'module', 'inspector', 'repl', 'wasi', 'trace_events']);
/** Packages whose purpose is to start processes (or that run a shell). */
const SPAWNING_PACKAGES = new Set([
  'execa', 'cross-spawn', 'shelljs', 'simple-git', 'node-pty', 'zx', 'tinyexec', 'nano-spawn', '@npmcli/promise-spawn', 'spawn-sync',
  'child-process-promise', 'child-process-ext', 'node-cmd', 'shell-exec', 'exec-sh', 'foreground-child', 'cross-env', 'npm-run-all',
  'concurrently', 'execa-cjs', 'await-spawn', 'spawn-async', 'promisify-child-process', 'sudo-prompt', 'vm2', 'isolated-vm', 'piscina',
  'workerpool', 'threads', 'tinypool', 'node-worker-threads-pool', 'safe-eval', 'static-eval', 'serialize-javascript', 'bullmq-sandbox',
]);
/** What a file may import from the chokepoint. */
const CHOKEPOINT_PUBLIC = new Set([
  'startTool', 'startToolSync', 'startToolThread', 'threadChannel', 'startQueueWorker', 'takeRefusals', 'ToolRefusedError',
  'isToolRefused', 'realFsSync', 'GIT_FORCED', 'ToolChild', 'ToolThread', 'ToolQueueWorker', 'ToolStartOptions', 'ToolSyncOptions',
  'ToolThreadOptions', 'Refusal', 'RefusalScope', 'withRefusalScope', 'takeRefusalsWhere',
  // The repo-runner agent's start (a process as an unprivileged session uid; refused unless the process is root).
  'startSandboxed', 'SandboxedStartOptions', 'SANDBOX_UID_MIN', 'SANDBOX_UID_MAX',
  // The pipeline hands over the program-naming keys of the scan target's git configuration. The setter
  // can only ADD forced pairs, and every value is one of the chokepoint's own constants (neutralGitPairsFor).
  'setScanTargetGitPrograms',
]);
const LOOKUP_ROOTS = new Set(['globalThis', 'global', 'process', 'Reflect', 'self', 'window']);

const SCRIPT_EXT = /\.(ts|js|mjs|cjs|mts|cts)$/;
const isTestFile = (rel: string) => /\.(test|spec)\.ts$/.test(rel) || rel.split(path.sep).includes('__fixtures__');

function walk(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === 'dist') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.isFile() && SCRIPT_EXT.test(e.name)) out.push(p);
  }
  return out;
}

/** Script files in the directories (and files) the Dockerfiles COPY from the build context, outside src/. */
function copiedScripts(): string[] {
  const out = new Set<string>();
  for (const df of ['Dockerfile', 'Dockerfile.scanner']) {
    const text = readFileSync(path.join(BACKEND, df), 'utf8');
    for (const m of text.matchAll(/^\s*COPY\s+(?!--from)((?:--\S+\s+)*)(.+)$/gm)) {
      const parts = m[2].trim().split(/\s+/);
      parts.pop(); // destination
      for (const src of parts) {
        const p = path.join(BACKEND, src);
        if (!existsSync(p) || p === SRC || p.startsWith(`${SRC}${path.sep}`)) continue;
        if (statSync(p).isDirectory()) for (const f of walk(p)) out.add(f);
        else if (SCRIPT_EXT.test(p)) out.add(p);
      }
    }
  }
  return [...out].sort();
}

/** Every file the rule covers. */
export function coveredFiles(): string[] {
  const inSrc = walk(SRC).filter((p) => !isTestFile(path.relative(SRC, p)));
  return [...inSrc, ...copiedScripts()].filter((p) => p !== CHOKEPOINT).sort();
}

/** A string built only from literals, or undefined. */
function fold(n: ts.Node): string | undefined {
  if (ts.isStringLiteralLike(n)) return n.text;
  if (ts.isNumericLiteral(n)) return n.text;
  if (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isNonNullExpression(n) || ts.isSatisfiesExpression(n)) return fold(n.expression);
  if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const a = fold(n.left); const b = fold(n.right);
    return a !== undefined && b !== undefined ? a + b : undefined;
  }
  if (ts.isTemplateExpression(n)) {
    let s = n.head.text;
    for (const sp of n.templateSpans) { const v = fold(sp.expression); if (v === undefined) return undefined; s += v + sp.literal.text; }
    return s;
  }
  if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
    const m = n.expression.name.text;
    const recv = n.expression.expression;
    const args = n.arguments.map(fold);
    if (args.some((a) => a === undefined)) return undefined;
    if (m === 'fromCharCode' && ts.isIdentifier(recv) && recv.text === 'String') return String.fromCharCode(...args.map(Number));
    if (m === 'join' && ts.isArrayLiteralExpression(recv)) {
      const els = recv.elements.map(fold);
      return els.some((e) => e === undefined) ? undefined : els.join(args[0] ?? ',');
    }
    const base = fold(recv);
    if (base === undefined) return undefined;
    if (m === 'concat') return base + args.join('');
    if (m === 'toLowerCase') return base.toLowerCase();
    if (m === 'trim') return base.trim();
    if (m === 'replace' || m === 'replaceAll') return args.length === 2 ? (base as string)[m](args[0]!, args[1]!) : undefined;
  }
  return undefined;
}

const moduleName = (spec: string) => spec.replace(/^node:/, '').split('/')[0];
const spawningPackage = (spec: string) => {
  const parts = spec.split('/');
  return SPAWNING_PACKAGES.has(spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]);
};

/** The rule, on one file's text. `file` is used for reporting and to resolve relative imports. */
export function violationsOf(file: string, text: string): string[] {
  const kind = /\.(js|mjs|cjs)$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const v: string[] = [];
  const at = (n: ts.Node) => `${path.basename(file)}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
  const checkString = (n: ts.Node, s: string, how: string) => {
    if (DENY_NAMES.has(s)) v.push(`${at(n)}: ${how} "${s}" names a primitive`);
    for (const sub of DENY_SUBSTRINGS) if (s.includes(sub)) v.push(`${at(n)}: ${how} contains "${sub}"`);
    if (DENY_MODULES.has(moduleName(s)) && /^(node:)?[a-z_]+$/.test(s)) v.push(`${at(n)}: ${how} "${s}" is a primitive module`);
  };
  const checkSpecifier = (n: ts.Node, spec: string) => {
    if (DENY_MODULES.has(moduleName(spec))) v.push(`${at(n)}: imports the primitive module "${spec}"`);
    if (spawningPackage(spec)) v.push(`${at(n)}: imports the spawning package "${spec}"`);
  };
  const isChokepoint = (spec: string) => {
    if (!spec.startsWith('.')) return false;
    const r = path.resolve(path.dirname(file), spec).replace(/\.(js|ts|mjs|cjs)$/, '');
    return r === CHOKEPOINT.replace(/\.ts$/, '');
  };

  const visit = (n: ts.Node): void => {
    if (ts.isJSDoc(n)) return;
    // A string in a TYPE (`type: 'a' | 'b'`) is erased by the compiler: it is never a value.
    if (ts.isLiteralTypeNode(n)) return;
    if (ts.isIdentifier(n) || ts.isPrivateIdentifier(n)) {
      // `declare global { ... }` augments types; it is not the global object.
      const augmentation = ts.isModuleDeclaration(n.parent) && n.parent.name === n && (n.parent.flags & ts.NodeFlags.GlobalAugmentation) !== 0;
      if (DENY_NAMES.has(n.text) && !augmentation) v.push(`${at(n)}: names the primitive "${n.text}"`);
    } else if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) {
      checkString(n, n.text, 'a string');
    } else if (ts.isBinaryExpression(n) || ts.isTemplateExpression(n) || ts.isCallExpression(n)) {
      const s = fold(n);
      if (s !== undefined && !ts.isStringLiteralLike(n)) checkString(n, s, 'a string built from literals');
    }
    if (ts.isElementAccessExpression(n)) {
      const key = fold(n.argumentExpression);
      if (key !== undefined) { if (DENY_NAMES.has(key)) v.push(`${at(n)}: element access ["${key}"] names a primitive`); }
      else {
        let r: ts.Expression = n.expression;
        while (ts.isParenthesizedExpression(r) || ts.isAsExpression(r) || ts.isNonNullExpression(r) || ts.isSatisfiesExpression(r) || ts.isTypeAssertionExpression(r)) r = r.expression;
        if (ts.isIdentifier(r) && LOOKUP_ROOTS.has(r.text)) v.push(`${at(n)}: ${r.text}[<non-literal>] lookup`);
      }
    }
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) {
      const spec = n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier) ? n.moduleSpecifier.text : undefined;
      if (spec !== undefined) {
        checkSpecifier(n, spec);
        if (isChokepoint(spec)) {
          if (ts.isExportDeclaration(n)) v.push(`${at(n)}: re-exports the chokepoint`);
          else {
            const c = n.importClause;
            if (!c || c.name) v.push(`${at(n)}: a default or side-effect import of the chokepoint`);
            const nb = c?.namedBindings;
            if (nb && ts.isNamespaceImport(nb)) v.push(`${at(n)}: a namespace import of the chokepoint`);
            if (nb && ts.isNamedImports(nb)) {
              for (const e of nb.elements) {
                const name = (e.propertyName ?? e.name).text;
                if (!CHOKEPOINT_PUBLIC.has(name)) v.push(`${at(n)}: imports the chokepoint internal "${name}"`);
              }
            }
          }
        }
      }
    }
    if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference)) {
      const e = n.moduleReference.expression;
      if (ts.isStringLiteral(e)) { checkSpecifier(n, e.text); if (isChokepoint(e.text)) v.push(`${at(n)}: import = of the chokepoint`); }
    }
    if (ts.isCallExpression(n)) {
      const callee = n.expression;
      const isImport = callee.kind === ts.SyntaxKind.ImportKeyword;
      const isRequire = ts.isIdentifier(callee) && callee.text === 'require';
      if (isImport || isRequire) {
        const arg = n.arguments[0];
        const spec = arg && ts.isStringLiteralLike(arg) ? arg.text : undefined;
        if (spec === undefined) v.push(`${at(n)}: ${isImport ? 'import()' : 'require()'} of a non-literal`);
        else {
          checkSpecifier(n, spec);
          if (isChokepoint(spec)) v.push(`${at(n)}: a dynamic import/require of the chokepoint`);
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return v;
}

/** The package.json rule. */
export function packageViolations(pkg: { dependencies?: Record<string, string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }): string[] {
  const v: string[] = [];
  for (const k of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
    for (const name of Object.keys(pkg[k] ?? {})) if (spawningPackage(name)) v.push(`package.json ${k}: ${name} is a spawning package`);
  }
  return v;
}

describe('the static rule: only the chokepoint names a process or evaluation primitive', () => {
  it('covers every shipped script: what it leaves out is exactly what tsconfig.json leaves out of the build', () => {
    const tsconfig = ts.parseConfigFileTextToJson('tsconfig.json', readFileSync(path.join(BACKEND, 'tsconfig.json'), 'utf8')).config as { exclude: string[]; include: string[]; compilerOptions: { allowJs?: boolean } };
    expect(tsconfig.include).toEqual(['src/**/*']);
    for (const x of ['src/**/*.test.ts', 'src/**/*.spec.ts', 'src/**/__fixtures__/**']) expect(tsconfig.exclude).toContain(x);
    // Nothing else under src is excluded from the build, so nothing else may be skipped here.
    expect(tsconfig.exclude.filter((x) => x.startsWith('src/')).sort()).toEqual(['src/**/*.test.ts', 'src/**/*.spec.ts', 'src/**/__fixtures__/**'].sort());
    const files = coveredFiles();
    expect(files.length).toBeGreaterThan(150);
    expect(files.some((f) => f.includes(`${path.sep}spawn${path.sep}`))).toBe(false); // the chokepoint is the only file there
    expect(files).toContain(path.join(SRC, 'services', 'scanners', 'argv-exec.ts'));
    expect(files).toContain(path.join(SRC, 'worker.ts'));
  });

  it('no covered file names a primitive, builds one from strings, or imports the chokepoint\'s internals', () => {
    const all: string[] = [];
    // consent-gate.test.ts writes a temporary __h2_fixture.ts into src and deletes it while the other test
    // files run: a file listed by the walk may be gone when it is read (it is then not a file that ships).
    const text = (f: string): string | null => {
      try { return readFileSync(f, 'utf8'); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null; throw e; }
    };
    for (const f of coveredFiles()) {
      const t = text(f);
      if (t !== null) all.push(...violationsOf(f, t).map((x) => `${path.relative(BACKEND, f)} ${x}`));
    }
    expect(all).toEqual([]);
  });

  it('backend/package.json lists no spawning package', () => {
    expect(packageViolations(JSON.parse(readFileSync(path.join(BACKEND, 'package.json'), 'utf8')))).toEqual([]);
  });

  it('the chokepoint is the only file in its directory, so nothing can hide next to it', () => {
    const dir = path.dirname(CHOKEPOINT);
    expect(readdirSync(dir).filter((f) => !/\.test\.ts$/.test(f)).sort()).toEqual(['chokepoint.ts']);
  });
});

describe('the static rule rejects each way around it (controls)', () => {
  const F = path.join(SRC, 'services', 'scanners', 'planted.ts');
  const bad: Array<[string, string]> = [
    ['an import of child_process', "import { spawn } from 'child_process';"],
    ['node: prefix', "import cp from 'node:child_process';"],
    ['a type-only import', "import type { ChildProcess } from 'node:child_process';"],
    ['require', "const cp = require('child_process');"],
    ['a non-literal require', 'const m = "x"; const cp = require(m);'],
    ['a non-literal dynamic import', 'const m = "x"; await import(m);'],
    ['string building with +', "const cp = await import('child_' + 'process');"],
    ['string building with join', "const n = ['child', 'process'].join('_');"],
    ['String.fromCharCode', 'const n = String.fromCharCode(101, 118, 97, 108);'],
    ['a template literal', 'const a = "child"; const n = `${a}_process`; const m = `child_process`;'],
    ['element access by literal', "declare const cp: Record<string, Function>; cp['execFileSync']('x');"],
    ['element access built from strings', "declare const cp: Record<string, unknown>; cp['exec' + 'FileSync'];"],
    ['destructuring', 'declare const m: any; const { execFileSync } = m;'],
    ['a re-export', "export { spawn } from 'child_process';"],
    ['worker_threads', "import { Worker } from 'worker_threads';"],
    ['the bullmq Worker (sandboxed processor)', "import { Worker } from 'bullmq';"],
    ['vm', "import vm from 'node:vm';"],
    ['cluster', "import cluster from 'cluster';"],
    ['createRequire', "import { createRequire } from 'module';"],
    ['process.binding', "process.binding('spawn_wrap');"],
    ['process.dlopen', 'process.dlopen({} as never, "/x.node");'],
    ['getBuiltinModule', "(process as any).getBuiltinModule('fs');"],
    ['process[...] built from strings', "(process as any)['bind' + 'ing']('x');"],
    ['a process lookup by variable', "const k = 'x'; (process as any)[k]('y');"],
    ['direct eval', "eval('1');"],
    ['indirect eval', "(0, eval)('1');"],
    ['the Function constructor', "new Function('return 1')();"],
    ['a constructor reached from a function', "(async () => 0).constructor('return 1');"],
    ['a globalThis string lookup', "(globalThis as any)['ev' + 'al']('1');"],
    ['a globalThis lookup by variable', "const k = ['e','v','a','l'].join(''); (globalThis as any)[k]('1');"],
    ['global', "(global as any).process;"],
    ['a string in a value position that is only typed', "const t: 'a' | 'b' = 'a'; const sinks = ['command', 'eval'];"],
    ['execa', "import { execa } from 'execa';"],
    ['simple-git', "import { simpleGit } from 'simple-git';"],
    ['the chokepoint test hook', "import { __testOnly } from './spawn/chokepoint.js';"],
    ['a namespace import of the chokepoint', "import * as c from './spawn/chokepoint.js';"],
    ['a re-export of the chokepoint', "export { startTool } from './spawn/chokepoint.js';"],
    ['a dynamic import of the chokepoint', "await import('./spawn/chokepoint.js');"],
    ['an internal of the chokepoint', "import { gate } from './spawn/chokepoint.js';"],
    ['a runner script embedded as a string', "const RUNNER = \"const { spawnSync } = require('child_process'); spawnSync('sh');\";"],
  ];
  it.each(bad)('rejects %s', (_label, src) => {
    expect(violationsOf(F, src).length).toBeGreaterThan(0);
  });

  it('accepts the public chokepoint functions, and ordinary code', () => {
    expect(violationsOf(F, "import { startTool, isToolRefused, type ToolChild } from './spawn/chokepoint.js';\nconst r = /x/.exec('x'); const o = { exec: 1 };")).toEqual([]);
    // Erased type literals and a global type augmentation are not values.
    expect(violationsOf(F, "interface S { type: 'eval' | 'module' }\ndeclare global { namespace Express { interface Request { u?: string } } }\nexport {};")).toEqual([]);
  });

  it('covers a file in a NEW subdirectory of src (the walk is recursive)', () => {
    const files = coveredFiles();
    const deepest = Math.max(...files.filter((f) => f.startsWith(SRC)).map((f) => path.relative(SRC, f).split(path.sep).length));
    expect(deepest).toBeGreaterThanOrEqual(4);
    expect(files).toContain(path.join(SRC, 'services', 'github', 'repository', 'repository.service.ts'));
  });

  it('covers script files COPYed into an image from outside src', () => {
    // Every COPY source that is a script directory is walked: here, the copies the Dockerfiles make today.
    const df = readFileSync(path.join(BACKEND, 'Dockerfile.scanner'), 'utf8');
    expect(df).toMatch(/^COPY scanner-tools\/package\.json/m);
    expect(copiedScripts().every((f) => !f.startsWith(SRC))).toBe(true);
  });

  it('the package.json rule rejects a spawning dependency', () => {
    expect(packageViolations({ dependencies: { execa: '9' } }).length).toBe(1);
    expect(packageViolations({ devDependencies: { 'simple-git': '3' } }).length).toBe(1);
    expect(packageViolations({ dependencies: { '@npmcli/promise-spawn': '7' } }).length).toBe(1);
    expect(packageViolations({ dependencies: { express: '4' } })).toEqual([]);
  });
});
