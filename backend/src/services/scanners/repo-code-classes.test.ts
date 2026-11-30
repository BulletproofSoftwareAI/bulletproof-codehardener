/**
 * Enforces repo-code-classes.ts: every source file in this directory is
 * declared, and the declaration matches the code.
 *
 *  1. Every non-test .ts file here has exactly one entry; no entry names a
 *     file that does not exist.
 *  2. SCANNER_MAP (pipeline.ts) and the declared scanners agree, name for name.
 *  3. gated: each scanner is in REPO_CODE_SCANNERS and its file calls the gate
 *     for it; every REPO_CODE_SCANNERS name is declared gated.
 *  4. neutralised: the file's source contains each declared mark, and its
 *     tools are reviewed neutralisations (NEUTRALISED_TOOLS).
 *  5. Declarations are exact: every program a file declares is named in it
 *     (a literal, its execShell for '/bin/sh', or a reviewed site), and every
 *     spawn-helper call passes the file's OWN adapter id as a literal.
 *  6. REVIEWED_SAFE_TOOLS holds none of RISKY_PROGRAMS.
 *
 * WHAT A FILE STARTS is not worked out here. The spawn chokepoint
 * (spawn/chokepoint.ts) enforces these declarations on every call at run time
 * (chokepoint.test.ts), and spawn/chokepoint.static.test.ts fails if any file
 * but the chokepoint names a process or evaluation primitive at all. The
 * per-pattern analyzer this file used to run (tests/helpers/spawn-rule.ts) is
 * retired: it was escaped five rounds in a row (VERDICT-13 to 17).
 *
 * What a gated or neutralised scanner actually starts without the opt-in is
 * checked by running it (repo-code.test.ts); the in-image proof is
 * tests/repo-code-markers (a marker fixture per gated and neutralised scanner).
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { SCANNER_FILE_CLASSES, REVIEWED_SAFE_TOOLS, NON_SCANNER_SPAWNERS } from './repo-code-classes.js';
import { REPO_CODE_SCANNERS } from './repo-code.js';

const DIR = __dirname;

/** Source without comments, and the text of its string and template literals (`${…}` as a placeholder). */
export function lex(src: string): { code: string; literals: string[] } {
  let code = '';
  const literals: string[] = [];
  let i = 0;
  const n = src.length;
  // Template literals nest through `${ … }`: a stack of brace depths.
  const tpl: number[] = [];
  let depth = 0;
  const readQuoted = (q: string): string => {
    let out = '';
    i++;
    while (i < n && src[i] !== q) {
      if (src[i] === '\\') { out += src.slice(i, i + 2); i += 2; continue; }
      if (src[i] === '\n') break;
      out += src[i++];
    }
    i++;
    return out;
  };
  const readTemplate = (): void => {
    // Called at a backtick or at the `}` that closes a `${`.
    i++;
    let out = '';
    while (i < n) {
      const c = src[i];
      if (c === '\\') { out += src.slice(i, i + 2); i += 2; continue; }
      if (c === '`') { i++; literals.push(out); code += '``'; return; }
      if (c === '$' && src[i + 1] === '{') {
        // A bare identifier inside `${…}` is kept by name, so a constant program path resolves.
        const id = /^\s*([A-Za-z_$][\w$]*)\s*\}/.exec(src.slice(i + 2, i + 80));
        const ph = id ? `__X_${id[1]}__` : '__X__';
        i += 2; literals.push(`${out}${ph}`); out = `${ph}`; tpl.push(depth); depth++; code += '`${'; return;
      }
      out += c; i++;
    }
    literals.push(out);
  };
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue; }
    if (c === '"' || c === "'") { const q = c; const t = readQuoted(q); literals.push(t); code += `${q}${t}${q}`; continue; }
    if (c === '`') { readTemplate(); continue; }
    if (c === '{') { depth++; code += c; i++; continue; }
    if (c === '}') {
      depth--;
      if (tpl.length && tpl[tpl.length - 1] === depth) { tpl.pop(); readTemplate(); continue; }
      code += c; i++; continue;
    }
    code += c; i++;
  }
  return { code, literals };
}

/**
 * Programs that run (or load as code) what the scanned repository wrote, when
 * pointed at it: interpreters, shells, package managers, build tools, test
 * runners, policy engines, config-as-code tools. None may ever be in
 * REVIEWED_SAFE_TOOLS; they appear only in gated files, or as the reviewed
 * tool of a neutralised file (NEUTRALISED_TOOLS).
 */
/** Shells (by basename). */
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'ash', 'busybox', 'fish', 'csh', 'tcsh', 'pwsh', 'powershell', 'cmd', 'cmd.exe']);

export const RISKY_PROGRAMS = new Set([
  'node', 'nodejs', 'deno', 'bun', 'tsx', 'ts-node', 'python', 'python2', 'python3', 'pypy', 'pypy3', 'ruby', 'php', 'perl', 'lua', 'Rscript',
  'java', 'dotnet', 'go', 'cargo', 'rustc', 'gcc', 'cc', 'clang', 'xsltproc', 'swift', 'erl', 'elixir', 'dart',
  ...SHELLS,
  'npm', 'npx', 'yarn', 'pnpm', 'corepack', 'pip', 'pip3', 'pipx', 'uv', 'uvx', 'poetry', 'pipenv', 'conda', 'hatch', 'tox', 'nox',
  'bundle', 'bundler', 'gem', 'rake', 'composer', 'mvn', 'gradle', 'gradlew', './gradlew', './mvnw', 'ant', 'sbt', 'make', 'cmake', 'ninja',
  'jest', 'mocha', 'vitest', 'pytest', 'c8', 'nyc', 'stryker', 'mutmut', 'playwright', 'artillery', 'locust', 'backstop', 'newman',
  'afl-fuzz', 'afl-cc', 'afl-clang-fast', 'opa', 'conftest', 'checkov', 'eslint', 'jscpd', 'knip', 'oxlint', 'spectral',
  'vale', 'poutine', 'phpstan', 'cdxgen', 'license_finder', 'pa11y', 'pa11y-ci',
  'terraform', 'tofu', 'terragrunt', 'pulumi', 'cdk', 'helmfile', 'ansible', 'ansible-playbook', 'vagrant', 'packer',
  'xargs', 'env', 'nohup', 'setsid', 'nice', 'stdbuf', 'sudo', 'su', 'chroot', 'nsenter', 'unshare', 'flock', 'script', 'expect',
]);

/** (file, tool) pairs of reviewed neutralisations: a neutralised file may start only these risky tools. */
const NEUTRALISED_TOOLS: Readonly<Record<string, readonly string[]>> = {
  'jscpd.ts': ['jscpd'], 'opa.ts': ['opa'], 'eslint-security.ts': ['node'], 'oxlint.ts': ['oxlint'], 'vale.ts': ['vale'],
  'poutine.ts': ['poutine'], 'spectral.ts': ['spectral'], 'giskard.ts': ['python3'],
};
/** Every non-test source file under `dir`, recursively (relative paths); __fixtures__ is test data, outside the build. */
function walkTs(dir: string, rel = ''): string[] {
  return readdirSync(path.join(dir, rel), { withFileTypes: true }).flatMap((e) => {
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) return e.name === '__fixtures__' || e.name === 'node_modules' ? [] : walkTs(dir, r);
    return /\.(ts|js|mjs|cjs)$/.test(e.name) && !/\.(test|spec|itest)\.ts$/.test(e.name) && !e.name.endsWith('.d.ts') ? [r] : [];
  });
}
/** Every source file in this directory and its subdirectories. */
const sourceFiles = () => walkTs(DIR).sort();
const read = (f: string) => readFileSync(path.join(DIR, f), 'utf8');

/** SCANNER_MAP's names, read from pipeline.ts. */
function scannerMapNames(): string[] {
  const s = read('pipeline.ts');
  const start = s.indexOf('const SCANNER_MAP');
  const body = s.slice(start, s.indexOf('\n};', start));
  return [...body.matchAll(/^\s*'?([\w-]+)'?:\s*run\w+/gm)].map((m) => m[1]).sort();
}

describe('every file in services/scanners is declared', () => {
  it('each non-test source file has an entry, and every entry names a file that exists', () => {
    const files = sourceFiles();
    expect(files.filter((f) => !(f in SCANNER_FILE_CLASSES)), 'files with no entry in repo-code-classes.ts').toEqual([]);
    expect(Object.keys(SCANNER_FILE_CLASSES).filter((f) => !existsSync(path.join(DIR, f))), 'entries for missing files').toEqual([]);
  });

  it('SCANNER_MAP and the declared scanners agree, name for name, each declared once', () => {
    const declared = Object.values(SCANNER_FILE_CLASSES).flatMap((c) => (c.kind === 'helper' ? [] : c.scanners));
    expect(declared.length).toBe(new Set(declared).size);
    expect([...declared].sort()).toEqual(scannerMapNames());
  });
});

describe('gated files', () => {
  const entries = Object.entries(SCANNER_FILE_CLASSES).filter(([, c]) => c.kind === 'gated');

  it('every REPO_CODE_SCANNERS name is declared gated, and every gated scanner is in REPO_CODE_SCANNERS', () => {
    const gatedNames = entries.flatMap(([, c]) => (c.kind === 'gated' ? c.scanners : [])).sort();
    expect(gatedNames).toEqual(Object.keys(REPO_CODE_SCANNERS).sort());
  });

  it.each(entries)('%s calls the gate for each of its scanners', (file, c) => {
    const { code } = lex(read(file));
    for (const name of c.kind === 'gated' ? c.scanners : []) {
      const gate = code.includes(`repoCodeGate('${name}'`)
        || (code.includes('repoCodeAllowed()') && code.includes(`repoCodeSkip('${name}'`));
      expect(gate, `${file} must call repoCodeGate('${name}', …) (or repoCodeAllowed + repoCodeSkip)`).toBe(true);
    }
  });
});

describe('neutralised files carry their neutralisation', () => {
  const entries = Object.entries(SCANNER_FILE_CLASSES).flatMap(([f, c]) =>
    c.kind === 'neutralised' ? [[f, c.marks, c.how] as const]
      : c.kind === 'gated' ? [
        ...(c.alsoNeutralised ? [[f, c.alsoNeutralised.marks, c.alsoNeutralised.how] as const] : []),
        ...(c.optInNeutralised ? [[f, c.optInNeutralised.marks, c.optInNeutralised.how] as const] : []),
      ] : []);

  it.each(entries)('%s', (file, marks, how) => {
    expect(how.length).toBeGreaterThan(20);
    expect(marks.length).toBeGreaterThan(0);
    const { code } = lex(read(file));
    const src = read(file);
    for (const m of marks) expect(code.includes(m) || src.includes(m), `${file} lacks "${m}"`).toBe(true);
  });
});

describe('the reviewed tool list', () => {
  it('holds no interpreter, shell, package manager, build tool, test runner or config-as-code tool', () => {
    expect(Object.keys(REVIEWED_SAFE_TOOLS).filter((t) => RISKY_PROGRAMS.has(t) || SHELLS.has(t))).toEqual([]);
  });
  it('every tool says why it does not execute repository content, and onlyIn names declared files', () => {
    for (const [t, { why, onlyIn }] of Object.entries(REVIEWED_SAFE_TOOLS)) {
      expect(why.length, t).toBeGreaterThan(10);
      const outside = new Set(Object.values(NON_SCANNER_SPAWNERS).map((d) => path.basename(d.file)));
      for (const f of onlyIn ?? []) expect(SCANNER_FILE_CLASSES[f] ?? (outside.has(f) || undefined), `${t} onlyIn ${f}`).toBeDefined();
    }
  });
  it('a neutralised file\'s tools are its reviewed neutralisations; checkov\'s and pa11y\'s default legs are the only default-mode ones in gated files, libyear\'s npm the only opt-in-only one', () => {
    const legs: string[] = [];
    const optInLegs: string[] = [];
    for (const [f, c] of Object.entries(SCANNER_FILE_CLASSES)) {
      if (c.kind === 'neutralised') {
        expect([...c.tools].sort(), f).toEqual([...(NEUTRALISED_TOOLS[f] ?? ['<not reviewed>'])].sort());
        for (const t of c.tools) expect(c.programs, f).toContain(t);
      }
      if (c.kind === 'gated' && c.alsoNeutralised) {
        legs.push([f, ...c.alsoNeutralised.programs].join(':'));
        for (const t of c.alsoNeutralised.programs) expect(c.programs, f).toContain(t);
      }
      if (c.kind === 'gated' && c.optInNeutralised) {
        optInLegs.push([f, ...c.optInNeutralised.programs].join(':'));
        for (const t of c.optInNeutralised.programs) expect(c.programs, f).toContain(t);
      }
    }
    expect(legs.sort()).toEqual(['checkov.ts:checkov', 'pa11y.ts:pa11y']);
    expect(optInLegs).toEqual(['libyear.ts:npm']);
  });
});

/** The spawn helpers. Each forwards to the chokepoint with the adapter id first; most take the program second. */
const PROGRAM_HELPERS = new Set(['execArgvTolerant', 'execArgvSync', 'execArgv', 'execFileNoThrow', 'runNpmCommand', 'runTool', 'spawnInRunHome', 'startToolSync', 'startTool']);
const OTHER_HELPERS = new Set(['execShell', 'startToolThread', 'startQueueWorker']);
const HELPERS = new Set([...PROGRAM_HELPERS, ...OTHER_HELPERS]);
/** Files that forward their caller's id: every helper call there passes the `adapter` parameter. */
const FORWARDERS = new Set(['argv-exec.ts', 'run-tool.ts', 'tool-env.ts', 'execFileNoThrow.ts']);

interface Decl { kind: string; programs: readonly string[]; sites?: readonly { program: string }[]; queue?: boolean }

/** Every way `file` uses a spawn helper, and what is wrong with it. */
export function callSiteViolations(file: string, text: string, id: string, d: Decl): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const v: string[] = [];
  const at = (n: ts.Node) => `${path.basename(file)}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
  const forwarder = FORWARDERS.has(path.basename(file));
  const visit = (n: ts.Node): void => {
    // A namespace import of a helper module would make every helper a property: refused.
    if (ts.isImportDeclaration(n) && n.importClause?.namedBindings && ts.isNamespaceImport(n.importClause.namedBindings)
      && ts.isStringLiteral(n.moduleSpecifier) && /(argv-exec|run-tool|tool-env|execFileNoThrow|chokepoint)(\.js)?$/.test(n.moduleSpecifier.text)) {
      v.push(`${at(n)}: a namespace import of ${n.moduleSpecifier.text}`);
    }
    // ...and so would a dynamic import of one (its result destructured under any name): static imports only.
    if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const a = n.arguments[0];
      if (!a || !ts.isStringLiteral(a) || /(argv-exec|run-tool|tool-env|execFileNoThrow|chokepoint)(\.js)?$/.test(a.text)) v.push(`${at(n)}: a dynamic import of a spawn-helper module`);
    }
    if (ts.isIdentifier(n) && HELPERS.has(n.text)) {
      const p = n.parent;
      const callee = (ts.isCallExpression(p) && p.expression === n)
        || (ts.isPropertyAccessExpression(p) && p.name === n && ts.isCallExpression(p.parent) && p.parent.expression === p);
      const declaration = ts.isImportSpecifier(p) || ts.isExportSpecifier(p) || ((ts.isFunctionDeclaration(p) || ts.isVariableDeclaration(p)) && p.name === n);
      const typeOnly = ts.isTypeQueryNode(p) || ts.isQualifiedName(p);
      // A property NAME (`{ execArgv: [...] }`, `o.execArgv`, `{ execArgv: x } = o`) is not the helper.
      const propertyName = ((ts.isPropertyAssignment(p) || ts.isPropertySignature(p) || ts.isPropertyDeclaration(p)) && p.name === n)
        || (ts.isBindingElement(p) && p.propertyName === n) || (ts.isPropertyAccessExpression(p) && p.name === n && !callee);
      if (propertyName) { ts.forEachChild(n, visit); return; }
      if (ts.isExportSpecifier(p)) v.push(`${at(n)}: re-exports the spawn helper ${n.text}`);
      else if (ts.isVariableDeclaration(p) || (ts.isParameter(p) && p.name === n)) v.push(`${at(n)}: binds a name of a spawn helper (${n.text}) to something else`);
      else if (!callee && !declaration && !typeOnly) v.push(`${at(n)}: uses the spawn helper ${n.text} as a value (call it directly)`);
      if (callee) {
        const call = (ts.isCallExpression(p) ? p : p.parent) as ts.CallExpression;
        const [a0, a1] = call.arguments;
        if (forwarder) {
          if (!a0 || !ts.isIdentifier(a0) || a0.text !== 'adapter') v.push(`${at(n)}: a forwarder passes its caller's \`adapter\`, not ${a0?.getText(sf)}`);
        } else {
          if (!a0 || !ts.isStringLiteral(a0) || a0.text !== id) v.push(`${at(n)}: ${n.text}(${a0?.getText(sf) ?? ''}, ...) must pass its own id '${id}' as a literal`);
          if (n.text === 'execShell') {
            if (d.kind !== 'gated' || !d.programs.includes('/bin/sh')) v.push(`${at(n)}: the shell (execShell) outside a gated adapter that declares '/bin/sh'`);
          } else if (n.text === 'startToolThread') {
            if (!a1 || !ts.isStringLiteral(a1) || !d.programs.includes(a1.text)) v.push(`${at(n)}: a worker thread that is not a declared literal name`);
          } else if (n.text === 'startQueueWorker') {
            if (!d.queue) v.push(`${at(n)}: a queue worker not declared`);
          } else if (PROGRAM_HELPERS.has(n.text)) {
            if (a1 && ts.isStringLiteral(a1)) {
              if (!d.programs.includes(a1.text)) v.push(`${at(n)}: starts '${a1.text}', which ${id} does not declare`);
            } else if (!(d.sites ?? []).length) {
              v.push(`${at(n)}: a program that is not a literal (${a1?.getText(sf) ?? 'none'}); declare a value-checked site or make it a literal`);
            }
          }
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return v;
}

describe('declarations are exact, and every spawn-helper call site matches them', () => {
  it.each(sourceFiles())('%s', (file) => {
    const c = SCANNER_FILE_CLASSES[file];
    expect(c, `${file} is not declared`).toBeDefined();
    const src = read(file);
    const { code, literals } = lex(src);
    const reviewedSites = new Set((c.sites ?? []).map((x) => x.program));
    for (const p of c.programs ?? []) {
      // A gated file's shell commands name their programs inside the command string.
      const inShell = c.kind === 'gated' && literals.some((l) => new RegExp(`(^|[\\s;&|(])${p.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}(\\s|$)`).test(l));
      const named = p === '/bin/sh' ? /\bexecShell\(/.test(code) : literals.includes(p) || reviewedSites.has(p) || inShell;
      expect(named, `${file} declares ${p}, which it never names (declarations are exact)`).toBe(true);
    }
    expect(callSiteViolations(path.join(DIR, file), src, file.replace(/\.ts$/, ''), c as Decl)).toEqual([]);
  });

  it('every file in backend/src that imports a spawn-helper module is declared (or is a forwarder)', () => {
    const SRC = path.join(DIR, '..', '..');
    const declared = new Set([
      ...Object.keys(SCANNER_FILE_CLASSES).map((f) => path.join(DIR, f)),
      ...Object.values(NON_SCANNER_SPAWNERS).map((d) => path.join(SRC, '..', d.file)),
      path.join(SRC, 'utils', 'execFileNoThrow.ts'),
    ]);
    const IMPORTS_HELPER = /from\s+['"][^'"]*\/(argv-exec|run-tool|tool-env|execFileNoThrow|chokepoint)(\.js)?['"]/;
    const strays = walkTs(SRC).map((f) => path.join(SRC, f))
      .filter((f) => IMPORTS_HELPER.test(lex(readFileSync(f, 'utf8')).code) && !declared.has(f));
    expect(strays.map((f) => path.relative(SRC, f))).toEqual([]);
  });

  it('the spawners outside this directory: declared with exactly what they name, every call site matching', () => {
    const root = path.join(DIR, '..', '..', '..');
    for (const [id, d] of Object.entries(NON_SCANNER_SPAWNERS)) {
      const f = path.join(root, d.file);
      expect(existsSync(f), d.file).toBe(true);
      const text = readFileSync(f, 'utf8');
      const { literals } = lex(text);
      for (const p of d.programs) expect(literals, `${d.file} declares ${p}`).toContain(p);
      expect([...text.matchAll(/\b(startQueueWorker|execArgv\w*|execFileNoThrow|runNpmCommand|startTool\w*|startSandboxed)\b(?:<[^>()]*>)?\(/g)].length, `${d.file} starts nothing`).toBeGreaterThan(0);
      expect(callSiteViolations(f, text, id, { kind: d.kind ?? 'helper', programs: d.programs, queue: d.queue })).toEqual([]);
    }
    // The forwarder outside this directory.
    const enf = path.join(root, 'src', 'utils', 'execFileNoThrow.ts');
    expect(callSiteViolations(enf, readFileSync(enf, 'utf8'), '(forwarder)', { kind: 'helper', programs: [] })).toEqual([]);
  });

  it('the call-site check rejects each way around a declaration (controls)', () => {
    const d: Decl = { kind: 'reviewed-safe', programs: ['trivy'] };
    const H = "import { execArgv, execShell, execArgvTolerant } from './argv-exec.js';\n";
    const bad = [
      "export const r = () => execArgv('probe', 'bash', ['/scan-target/x.sh']);",
      "export const r = () => execArgv('trivy', 'trivy', []);",
      "const BIN = 'trivy';\nexport const r = () => execArgv('probe', BIN, []);",
      "export const r = () => execShell('probe', 'trivy fs .');",
      "const box = { go: execArgvTolerant };\nexport const r = () => box.go('probe', 'bash', []);",
      "const via = (fn: typeof execArgv) => fn('probe', 'bash', []);\nexport const r = () => via(execArgv);",
      "const viaShadow = (execShell: typeof execArgvTolerant) => execShell('probe', 'trivy', []);\nexport const r = () => viaShadow(execArgvTolerant);",
      "export { execArgvTolerant as walkRun } from './argv-exec.js';",
      "export const r = (id: string) => execArgv(id, 'trivy', []);",
      "import * as ax from './argv-exec.js';\nexport const r = () => ax.execArgv('probe', 'trivy', []);",
      "export const r = async () => { const { execArgv: run } = await import('./argv-exec.js'); return run('probe', 'bash', []); };",
    ];
    for (const b of bad) expect(callSiteViolations('/x/probe.ts', H + b, 'probe', d).length, b).toBeGreaterThan(0);
    expect(callSiteViolations('/x/probe.ts', H + "export const r = () => execArgv('probe', 'trivy', ['fs', '/scan-target']);", 'probe', d)).toEqual([]);
  });
});

describe('a planted-marker fixture per gated and neutralised scanner (tests/repo-code-markers)', () => {
  const FIX = path.join(DIR, '..', '..', '..', 'tests', 'repo-code-markers', 'fixtures');
  const fixtures = readdirSync(FIX).filter((d) => existsSync(path.join(FIX, d, 'rcm.json')));
  const spec = (d: string) => JSON.parse(readFileSync(path.join(FIX, d, 'rcm.json'), 'utf8')) as { module: string; fn: string; kind: string };
  const textOf = (d: string): string => {
    const walk = (p: string): string[] => readdirSync(p, { withFileTypes: true })
      .flatMap((e) => (e.isDirectory() ? walk(path.join(p, e.name)) : [readFileSync(path.join(p, e.name), 'utf8')]));
    return walk(path.join(FIX, d)).join('\n');
  };
  const wanted = Object.entries(SCANNER_FILE_CLASSES).flatMap(([f, c]) => {
    const stem = f.replace(/\.ts$/, '');
    if (c.kind === 'gated') return [[stem, 'gated'], ...(c.alsoNeutralised || c.optInNeutralised ? [[stem, 'neutralised']] : [])];
    return c.kind === 'neutralised' ? [[stem, 'neutralised']] : [];
  });

  it.each(wanted)('%s (%s) has a fixture that plants a marker', (stem, kind) => {
    const mine = fixtures.filter((d) => spec(d).module === stem && spec(d).kind === kind);
    expect(mine.length, `no fixture with rcm.json { module: '${stem}', kind: '${kind}' }`).toBeGreaterThan(0);
    for (const d of mine) {
      expect(read(`${stem}.ts`)).toContain(`export async function ${spec(d).fn}(`);
      expect(textOf(d)).toMatch(/REPO-CODE-MARKER|\/rcm\//);
    }
  });

  it('every fixture belongs to a gated or neutralised scanner', () => {
    for (const d of fixtures) {
      const c = SCANNER_FILE_CLASSES[`${spec(d).module}.ts`];
      expect(c && (c.kind === 'gated' || c.kind === 'neutralised'), d).toBe(true);
    }
  });
});
