/**
 * Lint, policy and config-analysis adapters: a finding must be something the
 * tool reported, and "covered" must mean something was analysed.
 *
 * For each adapter: a placeholder entry (`{}`, an empty line, a summary line)
 * gives no finding; a tool that did not run, or output that cannot be read, is
 * errored or a gap, never a clean pass; and a real result still gives its
 * finding (positive control). Results are classified with the real pipeline
 * functions (`applyNonVacuityGate` then `classifyScannerEntry`).
 *
 * Fixtures under __fixtures__/fabrication-lint/ are real tool output captured
 * in the scanner images (`--network none`): actionlint 1.7.12, oxlint, vale 3,
 * opa 1.21.2, conftest 0.71.1, hadolint 2.14.0, typos 1.44.0, pytest 9.1.1 with
 * Hypothesis 6.170.13 (scanner image); poutine 1.1.6 and the giskard scan
 * script (scanner-extended image); knip 6.16.0 run locally from the npx cache.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, symlinkSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'fabrication-lint');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

interface ToolReply { match: RegExp; stdout?: string; stderr?: string; code?: number | string }

/** Shared fake world: shell commands, argv commands, and the files under /scan-target. */
const world = vi.hoisted(() => ({
  exec: [] as ToolReply[],
  execFile: [] as ToolReply[],
  files: new Map<string, string>(),
  llmFiles: [] as string[],
  symlinks: new Set<string>(),
  argvSeen: [] as Array<{ line: string; args: string[]; configContent: string | null }>,
}));

function exitError(code: number | string, stdout: string, stderr: string) {
  return Object.assign(new Error(`exit ${code}`), { code, stdout, stderr });
}

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const r = world.exec.find((x) => x.match.test(cmd));
    if (callback) {
      if (r?.code !== undefined && r.code !== 0) callback(exitError(r.code, r.stdout ?? '', r.stderr ?? ''));
      else callback(null, { stdout: r?.stdout ?? '', stderr: r?.stderr ?? '' });
    }
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    if (file === 'cat') {
      const content = world.files.get(args[0]);
      if (content === undefined) callback(exitError(1, '', `cat: ${args[0]}: No such file or directory`), '', `cat: ${args[0]}: No such file or directory`);
      else callback(null, content, '');
    } else {
      const line = [file, ...args].join(' ');
      const cfg = args.indexOf('--config') >= 0 ? args[args.indexOf('--config') + 1] : null;
      world.argvSeen.push({ line, args, configContent: cfg && !cfg.startsWith('/scan-target/') ? readFileSync(cfg, 'utf8') : null });
      const r = world.execFile.find((x) => x.match.test(line));
      if (!r) callback(Object.assign(new Error(`spawn ${file} ENOENT`), { code: 'ENOENT' }), '', '');
      else if (r.code !== undefined && r.code !== 0) callback(exitError(r.code, r.stdout ?? '', r.stderr ?? ''), r.stdout ?? '', r.stderr ?? '');
      else callback(null, r.stdout ?? '', r.stderr ?? '');
    }
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const inScanTarget = (p: unknown): p is string => typeof p === 'string' && (p === '/scan-target' || p.startsWith('/scan-target/'));

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const enoent = (p: string) => Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' });
  return {
    ...actual,
    existsSync: (p: string) => inScanTarget(p)
      ? world.files.has(p) || [...world.files.keys()].some((k) => k.startsWith(`${p}/`))
      : actual.existsSync(p),
    lstatSync: ((p: string, o?: { throwIfNoEntry?: boolean }) => {
      if (!inScanTarget(p)) return actual.lstatSync(p, o as never);
      if (world.symlinks.has(p)) return { isFile: () => false, isDirectory: () => false, isSymbolicLink: () => true };
      if (world.files.has(p)) return { isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false };
      if (o?.throwIfNoEntry === false) return undefined;
      throw enoent(p);
    }) as typeof actual.lstatSync,
    statSync: ((p: string, o?: { throwIfNoEntry?: boolean }) => {
      if (!inScanTarget(p)) return actual.statSync(p, o as never);
      if (world.files.has(p)) return { isFile: () => true, isDirectory: () => false };
      // A directory is any path with a file under it (as existsSync above).
      if ([...world.files.keys()].some((k) => k.startsWith(`${p}/`))) return { isFile: () => false, isDirectory: () => true };
      if (o?.throwIfNoEntry === false) return undefined;
      throw enoent(p);
    }) as typeof actual.statSync,
    readFileSync: ((p: string, o?: unknown) => {
      if (!inScanTarget(p)) return actual.readFileSync(p, o as never);
      const c = world.files.get(p);
      if (c === undefined) throw enoent(p);
      return c;
    }) as typeof actual.readFileSync,
  };
});

vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, o?: unknown) => {
      if (!inScanTarget(p)) return actual.readFile(p, o as never);
      const c = world.files.get(p);
      if (c === undefined) throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' });
      return c;
    }) as typeof actual.readFile,
  };
});

// giskard finds LLM imports with a file walk; the walk is not under test here.
vi.mock('./file-walk.js', async (orig) => ({
  ...(await orig<typeof import('./file-walk.js')>()),
  walkFiles: () => [],
  filesMatchingAll: () => world.llmFiles,
}));

// Tools that ship only in the extended image: their presence gate is not under test.
vi.mock('./extended-image.js', async (orig) => ({
  ...(await orig<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const job = (over: Partial<ScanJobData> = {}) =>
  ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'comprehensive', branch: 'main', scanners: [], ...over }) as unknown as ScanJobData;

function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

const sh = (match: RegExp, stdout = '', stderr = '') => world.exec.push({ match, stdout, stderr });
const argv = (match: RegExp, stdout = '', stderr = '', code: number | string = 0) => world.execFile.push({ match, stdout, stderr, code });
const file = (p: string, content: string) => world.files.set(p, content);
const titles = (r: ScannerResult) => r.findings.map((f) => f.title).join('\n');

beforeEach(() => {
  world.exec.length = 0;
  world.execFile.length = 0;
  world.files.clear();
  world.llmFiles = [];
  world.symlinks.clear();
  world.argvSeen.length = 0;
});

describe('actionlint', () => {
  const run = async () => (await import('./actionlint.js')).runActionlint(job());
  beforeEach(() => file('/scan-target/.github/workflows/ci.yml', 'name: ci\n'));

  for (const out of ['{}', '[{}]']) {
    it(`\`${out}\` -> no "GitHub Actions: undefined" finding, errored`, async () => {
      argv(/^actionlint /, out);
      const r = await run();
      expect(r.findings).toHaveLength(0);
      expect(classify(r)).toBe('errored');
    });
  }

  it('empty output (actionlint did not run) -> errored with what it said, never a clean pass', async () => {
    argv(/^actionlint /, '', fx('actionlint-no-project.stderr'), 3);
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('no project was found');
    expect(classify(r)).toBe('errored');
  });

  it('`[]` (measured clean output) -> covered with 0 findings', async () => {
    argv(/^actionlint /, '[]\n');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real report (positive control) -> one finding per error, none "undefined"', async () => {
    argv(/^actionlint /, fx('actionlint-dirty.json'), '', 1);
    const r = await run();
    expect(r.findings).toHaveLength(3);
    expect(r.findings[0].title).toMatch(/^GitHub Actions: "github\.event\.issue\.title" is potentially untrusted/);
    expect(r.findings[0].filePath).toBe('.github/workflows/ci.yml');
    expect(r.findings[0].lineNumber).toBe(7);
    expect(titles(r)).not.toContain('undefined');
    expect(classify(r)).toBe('covered');
  });
});

describe('oxlint', () => {
  const run = async () => (await import('./oxlint.js')).runOxlint(job());
  beforeEach(() => argv(/^find /,'/scan-target/a.js\n'));

  for (const out of ['[{}]', '{}\n{}']) {
    it(`${JSON.stringify(out)} -> no "oxlint: undefined" finding, errored`, async () => {
      argv(/^oxlint --format json \.$/,out);
      const r = await run();
      expect(r.findings).toHaveLength(0);
      expect(classify(r)).toBe('errored');
    });
  }

  it("'' (oxlint did not run) -> errored, not 'No output' success", async () => {
    argv(/^oxlint --format json \.$/,'');
    const r = await run();
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('non-JSON output -> errored', async () => {
    argv(/^oxlint --format json \.$/,'Failed to parse configuration\n');
    expect(classify(await run())).toBe('errored');
  });

  it('number_of_files: 0 -> analysis_incomplete gap', async () => {
    argv(/^oxlint --format json \.$/,'{ "diagnostics": [], "number_of_files": 0, "number_of_rules": 96 }');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('real clean report -> covered with 0 findings', async () => {
    argv(/^oxlint --format json \.$/,fx('oxlint-clean.json'));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real report (positive control) -> findings named by the rule oxlint gives in `code`', async () => {
    argv(/^oxlint --format json \.$/,fx('oxlint-dirty.json'));
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['OXLINT-eslint(no-debugger)', 'OXLINT-eslint(use-isnan)']);
    expect(r.findings[0].title).toBe('eslint(no-debugger): `debugger` statement is not allowed');
    expect(titles(r)).not.toMatch(/undefined|UNKNOWN/);
    expect(classify(r)).toBe('covered');
  });
});

describe('ruff', () => {
  it('runs with --no-cache: nothing is written into the scanned tree, no committed cache is read', async () => {
    argv(/^find /,'/scan-target/a.py\n');
    argv(/^ruff check /, '[]');
    await (await import('./ruff.js')).runRuff(job());
    // argv now: `--no-cache` is its own element, directly after `check`.
    const call = world.argvSeen.find((c) => c.line.startsWith('ruff '));
    expect(call?.args.slice(0, 2)).toEqual(['check', '--no-cache']);
  });
});

describe('vale', () => {
  const run = async () => (await import('./vale.js')).runVale(job());
  beforeEach(() => {
    argv(/^find /,'/scan-target/README.md\n');
    file('/scan-target/.vale.ini', '[*]\nBasedOnStyles = Vale\n');
  });

  it('`{"README.md":[{}]}` -> no "Documentation: undefined" finding, errored', async () => {
    argv(/^vale --no-global --output JSON/, '{"README.md":[{}]}');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('errored');
  });

  it("'' with vale's error object on stderr (no config) -> errored, naming the error", async () => {
    argv(/^vale --no-global --output JSON/, '', fx('vale-no-config.stderr'));
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('E100: no config file found');
    expect(classify(r)).toBe('errored');
  });

  for (const out of ['null', '[]', '{"README.md":{"Check":"x"}}']) {
    it(`${out.slice(0, 30)} -> errored, not 'No issues found'`, async () => {
      argv(/^vale --no-global --output JSON/, out);
      const r = await run();
      expect(r.findings).toHaveLength(0);
      expect(classify(r)).toBe('errored');
    });
  }

  it("vale's error object on stdout -> errored, naming the error", async () => {
    argv(/^vale --no-global --output JSON/, '{"Line":0,"Path":"","Text":"no config file found","Code":"E100","Span":0}');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.error).toContain('E100: no config file found');
    expect(classify(r)).toBe('errored');
  });

  it('`{}` (measured clean output) -> covered with 0 findings', async () => {
    argv(/^vale --no-global --output JSON/, '{}\n');
    expect(classify(await run())).toBe('covered');
  });

  it('real report (positive control) -> one finding per alert', async () => {
    argv(/^vale --no-global --output JSON/, fx('vale-dirty.json'));
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['VALE-VALE-REPETITION', 'VALE-VALE-SPELLING']);
    expect(r.findings[0].title).toBe("Documentation: 'is' is repeated!");
    expect(titles(r)).not.toContain('undefined');
    expect(classify(r)).toBe('covered');
  });
  it("the repository's own .vale.ini (a regular file) is passed with --config", async () => {
    argv(/^vale --no-global --output JSON/, fx('vale-dirty.json'), '', 1);
    const r = await run();
    expect(world.argvSeen.find((c) => c.line.startsWith('vale '))?.args).toEqual(['--no-global', '--output', 'JSON', '--config', '/scan-target/.vale.ini', '.']);
    expect(r.evidence?.configuration).toBe('Project .vale.ini');
  });

  it("without the opt-in the repository's .vale.ini is NOT used (its Transform runs XSLT): the private default, and the result says so", async () => {
    const saved = process.env.CODEHARDENER_RUN_REPO_CODE;
    delete process.env.CODEHARDENER_RUN_REPO_CODE;
    try {
      argv(/^vale --no-global --output JSON/, fx('vale-dirty.json'), '', 1);
      const r = await run();
      const call = world.argvSeen.find((c) => c.line.startsWith('vale '))!;
      const cfg = call.args[call.args.indexOf('--config') + 1];
      expect(call.args[0]).toBe('--no-global');
      expect(cfg.startsWith('/scan-target')).toBe(false);
      expect(call.configContent).toBe('[*.{md,rst,adoc}]\nBasedOnStyles = Vale\n');
      expect(r.evidence?.configuration).toMatch(/project's \.vale\.ini was not used/);
    } finally {
      if (saved === undefined) delete process.env.CODEHARDENER_RUN_REPO_CODE; else process.env.CODEHARDENER_RUN_REPO_CODE = saved;
    }
  });

  it('no .vale.ini -> the default config from a private temp dir outside the target, removed afterwards', async () => {
    world.files.delete('/scan-target/.vale.ini');
    argv(/^vale --no-global --output JSON/, '{}\n');
    await run();
    const call = world.argvSeen.find((c) => c.line.startsWith('vale '))!;
    const cfg = call.args[call.args.indexOf('--config') + 1];
    expect(cfg.startsWith('/scan-target')).toBe(false);
    expect(call.configContent).toBe('[*.{md,rst,adoc}]\nBasedOnStyles = Vale\n');
    expect(existsSync(cfg)).toBe(false);
  });

  it('a committed .vale.ini symlink is never used or written through: the default config is passed instead', async () => {
    world.files.delete('/scan-target/.vale.ini');
    world.symlinks.add('/scan-target/.vale.ini');
    argv(/^vale --no-global --output JSON/, fx('vale-dirty.json'), '', 1);
    const r = await run();
    const call = world.argvSeen.find((c) => c.line.startsWith('vale '))!;
    expect(call.args[call.args.indexOf('--config') + 1]).not.toBe('/scan-target/.vale.ini');
    expect(r.evidence?.configuration).toContain('Default Vale style');
  });

  it('real filesystem: a dangling .vale.ini symlink pointing outside the target creates nothing outside it', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'vale-link-'));
    const [t, o, c] = ['target', 'outside', 'cfg'].map((d) => path.join(root, d));
    for (const d of [t, o, c]) mkdirSync(d);
    try {
      writeFileSync(path.join(t, 'README.md'), '# T\n\nThis is is text.\n');
      symlinkSync(path.join(o, 'written-by-scanner'), path.join(t, '.vale.ini'));
      // This test's own target: the describe's `find` answer (/scan-target/README.md) must not answer first.
      world.execFile.length = 0;
      argv(/^find /,`${t}/README.md\n`);
      argv(/^vale --no-global --output JSON/, '{}\n');
      const { runValeIn } = await import('./vale.js');
      const r = await runValeIn(t, c);
      expect(r.success).toBe(true);
      expect(readdirSync(o)).toEqual([]);
      expect(readdirSync(t).sort()).toEqual(['.vale.ini', 'README.md']);
      const call = world.argvSeen.find((x) => x.line.startsWith('vale '))!;
      expect(call.args[call.args.indexOf('--config') + 1]).toBe(path.join(c, 'vale.ini'));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('knip', () => {
  const run = async () => (await import('./knip.js')).runKnip(job());
  beforeEach(() => {
    file('/scan-target/package.json', '{}');
    sh(/npm install/, '');
  });

  it('an issue row with nothing listed -> no "Unused export ... Type: undefined" finding', async () => {
    sh(/npx --yes knip/, '{"issues":[{"file":"package.json"}]}');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real knip 6.16 report (positive control) -> each listed issue under its own rule, nothing invented', async () => {
    sh(/npx --yes knip/, fx('knip-6.16.json'));
    const r = await run();
    expect(r.findings.map((f) => [f.ruleId, f.filePath])).toEqual([
      ['KNIP-UNUSED-FILE', 'src/orphan.js'],
      ['KNIP-UNUSED-DEP', 'package.json'],
      ['KNIP-UNLISTED-DEP', 'src/index.js'],
      ['KNIP-UNUSED-EXPORT', 'src/a.js'],
    ]);
    expect(r.findings[3].title).toBe('Unused export: unusedThing in src/a.js');
    expect(r.findings.map((f) => `${f.title} ${f.description}`).join('\n')).not.toMatch(/undefined|unknown/);
  });

  it('the flat {file, symbol, type} shape still gives its finding', async () => {
    sh(/npx --yes knip/, '{"issues":[{"file":"/scan-target/src/a.ts","symbol":"helper","type":"exports"}]}');
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].title).toBe('Unused export: helper in src/a.ts');
  });
});

describe('opa', () => {
  const run = async () => (await import('./opa.js')).runOPA(job());
  const POLICY = 'package x\n\nimport rego.v1\n\ndefault allow := false\n\nallow if input.user == "admin"\n';
  // `opa capabilities --current` (trimmed): the adapter derives its offline capabilities file from it.
  beforeEach(() => argv(/^opa capabilities --current$/, '{"builtins":[{"name":"http.send"},{"name":"net.lookup_ip_addr"}],"features":[]}'));

  it('every opa check and opa test runs with the offline capabilities file (allow_net: [])', async () => {
    argv(/^find /,'/scan-target/p.rego\n');
    file('/scan-target/p.rego', POLICY);
    file('/scan-target/p_test.rego', 'package x_test\n');
    argv(/^opa check/, '');
    argv(/^opa test/, '[]');
    await run();
    const opaRuns = world.argvSeen.filter((c) => /^opa (check|test)\b/.test(c.line));
    expect(opaRuns.length).toBe(2);
    for (const c of opaRuns) expect(c.line).toMatch(/ --capabilities \S+\/capabilities\.json /);
    const { opaOfflineCapabilities } = await import('./opa.js');
    const caps = JSON.parse(opaOfflineCapabilities('{"builtins":[{"name":"http.send"}],"allow_net":["evil.example"]}'));
    expect(caps.allow_net).toEqual([]);
    expect(caps.builtins).toEqual([{ name: 'http.send' }]);
  });

  it('no capabilities file (opa capabilities fails or prints junk) -> errored, no policy evaluated', async () => {
    world.execFile.length = 0;
    argv(/^find /,'/scan-target/p.rego\n');
    file('/scan-target/p.rego', POLICY);
    argv(/^opa capabilities/, 'not json');
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/NOT checked/);
    expect(world.argvSeen.some((c) => /^opa (check|test)\b/.test(c.line))).toBe(false);
  });

  it('`opa check` summary line is not an error: two errors -> exactly two findings, with lines', async () => {
    argv(/^find /,'/scan-target/bad.rego\n');
    file('/scan-target/bad.rego', POLICY);
    file('/scan-target/bad_test.rego', 'package x_test\n');
    argv(/^opa check/, '', fx('opa-check-two-errors.txt'), 1);
    argv(/^opa test/, '[]');
    const r = await run();
    const errs = r.findings.filter((f) => f.ruleId === 'OPA-POLICY-ERROR');
    expect(errs.map((f) => f.lineNumber)).toEqual([7, 10]);
    expect(errs.map((f) => f.description)).toEqual([
      'rego_compile_error: assigned var y unused',
      'rego_unsafe_var_error: var bar is unsafe',
    ]);
    expect(errs.some((f) => /errors? occurred/.test(f.description ?? ''))).toBe(false);
  });

  it('single-line form `1 error occurred: <file>:5: ...` -> one finding at line 5', async () => {
    argv(/^find /,'/scan-target/one.rego\n');
    file('/scan-target/one.rego', POLICY);
    file('/scan-target/one_test.rego', 'package x_test\n');
    argv(/^opa check/, '', fx('opa-check-one-error.txt'), 1);
    argv(/^opa test/, '[]');
    const r = await run();
    const errs = r.findings.filter((f) => f.ruleId === 'OPA-POLICY-ERROR');
    expect(errs).toHaveLength(1);
    expect(errs[0].lineNumber).toBe(5);
  });

  it('opa failing without a policy error (bad flag) -> errored, not a policy finding', async () => {
    argv(/^find /,'/scan-target/p.rego\n');
    file('/scan-target/p.rego', POLICY);
    argv(/^opa check/, '', 'Error: unknown flag: --strict\n', 1);
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('errored');
  });

  it('a test file is not reported as a policy missing tests; a policy without tests still is', async () => {
    argv(/^find /,'/scan-target/p.rego\n/scan-target/p_test.rego\n/scan-target/q.rego\n');
    file('/scan-target/p.rego', POLICY);
    file('/scan-target/p_test.rego', 'package x_test\n');
    file('/scan-target/q.rego', POLICY);
    argv(/^opa check/, '');
    argv(/^opa test/, '[{"name":"test_admin","package":"data.x_test"}]');
    const r = await run();
    expect(r.findings.filter((f) => f.ruleId === 'OPA-NO-TESTS').map((f) => f.filePath)).toEqual(['q.rego']);
    expect(classify(r)).toBe('covered');
  });
});

describe('conftest', () => {
  const run = async () => (await import('./conftest.js')).runConftest(job());
  // `test -d /scan-target/policy` is in-process now (testDir): the directory exists because a policy is in it.
  beforeEach(() => file('/scan-target/policy/main.rego', 'package main\n'));
  const yamlFiles = (...paths: string[]) => sh(/-name "\*\.yaml" -type f/, paths.join('\n'));

  it('warnings and exceptions without msg -> no findings', async () => {
    yamlFiles('/scan-target/x.yaml');
    argv(/^conftest test \/scan-target\/x\.yaml/, '[{"filename":"/scan-target/x.yaml","namespace":"main","successes":1,"warnings":[{}],"exceptions":[{}]}]');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('a failure without msg -> no finding, and the file still counts as tested', async () => {
    yamlFiles('/scan-target/x.yaml');
    argv(/^conftest test \/scan-target\/x\.yaml/, '[{"filename":"/scan-target/x.yaml","namespace":"main","successes":1,"failures":[{}]}]');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('`Error: ...` instead of a report for the only file -> errored, not swallowed', async () => {
    yamlFiles('/scan-target/broken.yaml');
    argv(/^conftest test/, '', fx('conftest-broken-yaml.txt'), 1);
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('parse configurations');
    expect(classify(r)).toBe('errored');
  });

  it('0 policy rules evaluated (successes 0, nothing listed) -> analysis_incomplete gap', async () => {
    yamlFiles('/scan-target/x.yaml');
    argv(/^conftest test/, '[{"filename":"/scan-target/x.yaml","namespace":"main","successes":0}]');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('real clean report (successes 2) -> covered with 0 findings', async () => {
    yamlFiles('/scan-target/svc.yaml');
    argv(/^conftest test/, fx('conftest-svc.json'));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real report (positive control) + a file it could not test -> findings kept, gap', async () => {
    yamlFiles('/scan-target/pod.yaml', '/scan-target/broken.yaml');
    argv(/^conftest test \/scan-target\/pod\.yaml/, fx('conftest-pod.json'), '', 1);
    argv(/^conftest test \/scan-target\/broken\.yaml/, '', fx('conftest-broken-yaml.txt'), 1);
    const r = await run();
    expect(r.findings.map((f) => [f.ruleId, f.description])).toEqual([
      ['CONFTEST-FAIL', 'pods are not allowed'],
      ['CONFTEST-WARN', 'pod warning'],
    ]);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });
});

describe('falco', () => {
  const run = async () => (await import('./falco.js')).runFalco(job());

  it('a macro/list preamble before the first rule is not a rule missing its priority', async () => {
    argv(/^find /,'/scan-target/rules-falco.yaml\n');
    file('/scan-target/rules-falco.yaml', [
      '- list: shells', '  items: [bash, sh]', '',
      '- macro: spawned_shell', '  condition: proc.name in (shells)', '',
      '- rule: Shell in container', '  desc: a shell', '  condition: spawned_shell', '  output: shell', '  priority: WARNING', '',
      '- macro: trailing_macro', '  condition: always_true', '',
    ].join('\n'));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('a rule without priority (positive control) -> FALCO-MISSING-PRIORITY for that rule', async () => {
    argv(/^find /,'/scan-target/rules-falco.yaml\n');
    file('/scan-target/rules-falco.yaml', '- macro: m\n  condition: evt.type = open\n\n- rule: No priority\n  desc: d\n  condition: m\n  output: x\n');
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['FALCO-MISSING-PRIORITY']);
    expect(r.findings[0].title).toBe('Falco: Missing Priority - No priority');
  });

  it('a falco*.yaml with no rules -> analysis_incomplete gap, not covered', async () => {
    argv(/^find /,'/scan-target/falco.yaml\n');
    file('/scan-target/falco.yaml', 'json_output: true\nrules_file:\n  - /etc/falco/falco_rules.yaml\n');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('no rule file could be read -> errored', async () => {
    argv(/^find /,'/scan-target/gone-falco.yaml\n');
    const r = await run();
    expect(classify(r)).toBe('errored');
  });
});

describe('toxiproxy', () => {
  const run = async () => (await import('./toxiproxy.js')).runToxiproxy(job());
  const compose = (content: string, cfg = '') => {
    argv(/^find \/scan-target \( -name \*toxiproxy\* /, cfg);
    argv(/^find \/scan-target -name docker-compose\*\.yml /, '/scan-target/deploy/docker-compose.prod.yml\n');
    file('/scan-target/deploy/docker-compose.prod.yml', content);
  };

  it('a declared database and no chaos config -> not applicable with no finding; the hint cites the line', async () => {
    compose('services:\n  api:\n    image: node:22\n  db:\n    image: postgres:16-alpine\n');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('no_config_files');
    expect(classify(r)).toBe('not_applicable');
    expect(r.skipHint).toContain('deploy/docker-compose.prod.yml:5');
    expect(r.skipHint).toContain('image: postgres:16-alpine');
  });

  it('"redis" only as a word (env var), no database service -> no database cited', async () => {
    compose('services:\n  api:\n    image: node:22\n    environment:\n      REDIS_URL: ""\n');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipHint).toBe('No Toxiproxy config files and no database service in docker-compose');
  });

  it('compose names toxiproxy but there is no config file -> declared skip, not covered', async () => {
    compose('services:\n  toxiproxy:\n    image: ghcr.io/shopify/toxiproxy\n');
    const r = await run();
    expect(r.skipped).toBe(true);
    expect(classify(r)).not.toBe('covered');
  });

  it('config files that cannot be read -> errored', async () => {
    compose('services: {}\n', '/scan-target/toxiproxy.json\n');
    expect(classify(await run())).toBe('errored');
  });

  it('a readable config (positive control) -> its finding, covered', async () => {
    compose('services: {}\n', '/scan-target/toxiproxy.json\n');
    file('/scan-target/toxiproxy.json', '[{"name":"db","listen":"0.0.0.0:5433","upstream":"localhost:5432"}]');
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['TOXIPROXY-HARDCODED-HOST']);
    expect(classify(r)).toBe('covered');
  });
});

describe('giskard', () => {
  const run = async () => (await import('./giskard.js')).runGiskard(job());
  beforeEach(() => { world.llmFiles = ['/scan-target/app.py']; });

  it('`{"vulnerabilities":[{}]}` -> no medium "LLM vulnerability: prompt-injection", errored', async () => {
    argv(/^python3 -I -c /,'{"vulnerabilities":[{}]}');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('errored');
  });

  it('real output with scan_error (giskard.scan missing in the image) -> errored, not a clean scan', async () => {
    argv(/^python3 -I -c /,fx('giskard-scan-error.json'));
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain("has no attribute 'scan'");
    expect(classify(r)).toBe('errored');
  });

  for (const out of ['', 'Traceback (most recent call last):\n']) {
    it(`${JSON.stringify(out.slice(0, 12))} -> errored, not success`, async () => {
      argv(/^python3 -I -c /,out);
      expect(classify(await run())).toBe('errored');
    });
  }

  it('a named, described issue (positive control) -> its finding', async () => {
    argv(/^python3 -I -c /,JSON.stringify({ vulnerabilities: [{ name: 'Prompt injection', description: 'The model followed injected instructions', severity: 'major', category: 'prompt-injection', details: 'payload: ignore previous' }] }));
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].severity).toBe('high');
    expect(r.findings[0].title).toBe('Prompt injection: The model followed injected instructions');
    expect(classify(r)).toBe('covered');
  });
});

describe('hypothesis', () => {
  const run = async () => (await import('./hypothesis.js')).runHypothesis(job());
  const pytest = (out: string) => {
    argv(/^find /,'/scan-target/test_prop.py\n');
    // The `cat ... | grep -i hypothesis` dependency check reads the files in-process now.
    file('/scan-target/pyproject.toml', '[project]\ndependencies = ["hypothesis==6.170.13"]\n');
    sh(/python3 -m pytest/, out);
  };

  it('an empty `FAILED ` line -> no "Property test failure"', async () => {
    pytest('F\nFAILED \n1 failed in 0.10s\n');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('gap');
  });

  it('an ordinary pytest failure (real output) -> not a property-test finding; -x stopped the run -> gap', async () => {
    pytest(fx('pytest-plain.txt'));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('test_plain.py::test_plain');
    expect(classify(r)).toBe('gap');
  });

  for (const name of ['pytest-none.txt', 'pytest-collerr.txt']) {
    it(`${name} (0 tests ran) -> gap, not success`, async () => {
      pytest(fx(name));
      const r = await run();
      expect(r.findings).toHaveLength(0);
      expect(classify(r)).toBe('gap');
    });
  }

  for (const out of ['', '/usr/bin/python3: No module named pytest\n']) {
    it(`no pytest summary (${JSON.stringify(out.slice(0, 20))}) -> errored`, async () => {
      pytest(out);
      expect(classify(await run())).toBe('errored');
    });
  }

  it('a Hypothesis counterexample (positive control, real output) -> one finding with the counterexample', async () => {
    pytest(fx('pytest-prop.txt'));
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].ruleId).toBe('HYPOTHESIS-COUNTEREXAMPLE');
    expect(r.findings[0].title).toBe('Property test failure: test_abs_positive');
    expect(r.findings[0].filePath).toBe('test_prop.py');
    expect(r.findings[0].description).toContain('Counterexample: test_abs_positive(');
    expect(classify(r)).toBe('covered');
  });
});

describe('typos', () => {
  const run = async () => (await import('./typos.js')).runTypos(job());
  /**
   * The fixtures are the old shell command's output (`typos ...; echo
   * "typos-exit:$?"`). typos runs as argv now and its exit status is the
   * process's: the trailing status line becomes the exit code (127, the shell's
   * missing binary, is spawn's ENOENT). Output with no status line is a run with
   * no exit status: a spawn failure other than ENOENT (EACCES).
   */
  const typos = (out: string) => {
    const m = /^typos-exit:(\d+)\n?$/m.exec(out);
    const status = m ? Number(m[1]) : null;
    argv(/^typos --format json \.$/, m ? out.replace(m[0], '') : out, '', status === null ? 'EACCES' : status === 127 ? 'ENOENT' : status);
  };

  it('real clean run (no output, exit 0) -> covered', async () => {
    typos(fx('typos-clean.out'));
    expect(classify(await run())).toBe('covered');
  });

  it('missing binary (exit 127) -> tool_not_installed gap, not "No typos found"', async () => {
    typos(fx('typos-missing.out'));
    const r = await run();
    expect(r.skipReason).toBe('tool_not_installed');
    expect(classify(r)).toBe('gap');
  });

  for (const out of ['', 'typos-exit:1\n']) {
    it(`${JSON.stringify(out)} (no report, no clean exit) -> errored`, async () => {
      typos(out);
      expect(classify(await run())).toBe('errored');
    });
  }

  it('non-JSON output -> errored', async () => {
    typos('error: invalid config\ntypos-exit:2\n');
    expect(classify(await run())).toBe('errored');
  });

  it('real typos (positive control) -> one finding each', async () => {
    typos(fx('typos-dirty.out'));
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['Typo: "teh" should be "the"', 'Typo: "recieve" should be "receive"']);
  });
});

describe('poutine', () => {
  const run = async () => (await import('./poutine.js')).runPoutine(job());
  beforeEach(() => file('/scan-target/.github/workflows/pr.yml', 'on: pull_request_target\n'));

  for (const out of ['', 'null', '{}', '{"rules":[{}]}']) {
    it(`${JSON.stringify(out)} -> errored, not 'No issues found'`, async () => {
      argv(/^poutine analyze_local/, out);
      const r = await run();
      expect(r.findings).toHaveLength(0);
      expect(classify(r)).toBe('errored');
    });
  }

  it('real clean report (rule catalogue, no findings) -> covered with 0', async () => {
    argv(/^poutine analyze_local/, fx('poutine-clean.json'));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real report (positive control) -> every finding, read from `findings` (not the `rules` catalogue)', async () => {
    argv(/^poutine analyze_local/, fx('poutine-dirty.json'));
    const r = await run();
    expect(r.findings.map((f) => [f.ruleId, f.severity, f.filePath, f.lineNumber])).toEqual([
      ['POUTINE-UNTRUSTED-CHECKOUT-EXEC', 'high', '.github/workflows/pr.yml', 11],
      ['POUTINE-INJECTION', 'medium', '.github/workflows/pr.yml', 10],
      ['POUTINE-DEFAULT-PERMISSIONS-ON-RISKY-EVENTS', 'medium', '.github/workflows/pr.yml', null],
    ]);
    expect(r.findings[0].title).toBe('Arbitrary Code Execution from Untrusted Code Changes');
    expect(classify(r)).toBe('covered');
  });

  it('reads no configuration from the repository: a private empty --config, a private cwd, no release check', async () => {
    argv(/^poutine analyze_local/, fx('poutine-clean.json'));
    await run();
    const call = world.argvSeen.find((c) => c.line.startsWith('poutine '))!;
    expect(call.args.slice(0, 2)).toEqual(['analyze_local', '/scan-target']);
    const cfg = call.args[call.args.indexOf('--config') + 1];
    expect(cfg.startsWith('/scan-target')).toBe(false);
    expect(call.configContent).toBe('{}\n');
    expect(call.args).toContain('--disable-version-check');
  });
});

describe('phpstan', () => {
  const run = async () => (await import('./phpstan.js')).runPhpstan(job());
  beforeEach(() => argv(/^find /,'/scan-target/a.php\n'));

  for (const out of ['', 'PHP Fatal error:  Allowed memory size exhausted in phar:///phpstan.phar\n']) {
    it(`${JSON.stringify(out.slice(0, 16))} -> errored, not success`, async () => {
      sh(/phpstan analyse/, out);
      const r = await run();
      expect(r.success).toBe(false);
      expect(classify(r)).toBe('errored');
    });
  }

  it('top-level `errors` (internal error) -> analysis_incomplete gap', async () => {
    sh(/phpstan analyse/, '{"totals":{"errors":1,"file_errors":0},"files":[],"errors":["Internal error: Child process error"]}');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('Internal error');
    expect(classify(r)).toBe('gap');
  });

  it('clean report -> covered', async () => {
    sh(/phpstan analyse/, '{"totals":{"errors":0,"file_errors":0},"files":[],"errors":[]}');
    expect(classify(await run())).toBe('covered');
  });

  it('a file error (positive control) -> its finding', async () => {
    sh(/phpstan analyse/, '{"totals":{"errors":0,"file_errors":1},"files":{"/scan-target/a.php":{"errors":1,"messages":[{"message":"Undefined variable: $x","line":3,"ignorable":true}]}},"errors":[]}');
    const r = await run();
    expect(r.findings.map((f) => [f.title, f.lineNumber])).toEqual([['PHPStan: Undefined variable: $x', 3]]);
    expect(classify(r)).toBe('covered');
  });
});

describe('hadolint', () => {
  const run = async () => (await import('./hadolint.js')).runHadolint(job());

  it("'' for the only Dockerfile (hadolint did not lint it) -> errored", async () => {
    argv(/^find /,'/scan-target/Dockerfile\n');
    argv(/^hadolint /, '', 'hadolint: /scan-target/Dockerfile: withBinaryFile: does not exist', 1);
    const r = await run();
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('non-JSON output -> errored, not swallowed', async () => {
    argv(/^find /,'/scan-target/Dockerfile\n');
    argv(/^hadolint /, 'hadolint: <stdin>: hGetContents: invalid argument\n', '', 1);
    expect(classify(await run())).toBe('errored');
  });

  it('`[]` -> covered with 0 findings', async () => {
    argv(/^find /,'/scan-target/Dockerfile\n');
    argv(/^hadolint /, '[]');
    expect(classify(await run())).toBe('covered');
  });

  it('real report (positive control) + a Dockerfile it did not lint -> findings kept, gap', async () => {
    argv(/^find /,'/scan-target/Dockerfile\n/scan-target/svc/Dockerfile\n');
    argv(/^hadolint --format json \/scan-target\/Dockerfile$/, fx('hadolint-dirty.json'), '', 1);
    argv(/^hadolint --format json \/scan-target\/svc\/Dockerfile$/, '', 'boom', 1);
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['DL3006', 'DL3008', 'DL3015', 'DL3014']);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });
});

describe('dockle', () => {
  const run = async (over: Partial<ScanJobData> = {}) => (await import('./dockle.js')).runDockle(job(over));

  it('image scan fails and there is no Dockerfile -> errored, not success', async () => {
    argv(/^dockle /, '', 'unable to inspect the image (alpine:3.20)', 1);
    argv(/^find /,'');
    const r = await run({ containerImage: 'alpine:3.20' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('unable to inspect the image');
    expect(classify(r)).toBe('errored');
  });

  it('image scan fails, Dockerfile checks run -> their findings kept, but a gap (the image was not checked)', async () => {
    argv(/^dockle /, '', 'unable to inspect the image', 1);
    argv(/^find /,'/scan-target/Dockerfile\n');
    file('/scan-target/Dockerfile', 'FROM node:latest\n');
    const r = await run({ containerImage: 'alpine:3.20' });
    expect(r.findings.map((f) => f.ruleId)).toContain('DKL-DI-0001');
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('alpine:3.20');
    expect(classify(r)).toBe('gap');
  });

  it('no Dockerfile could be read -> errored, not "No issues found"', async () => {
    argv(/^find /,'/scan-target/Dockerfile\n');
    const r = await run();
    expect(classify(r)).toBe('errored');
  });

  it('a readable Dockerfile (positive control) -> regex findings, covered', async () => {
    argv(/^find /,'/scan-target/Dockerfile\n');
    file('/scan-target/Dockerfile', 'FROM node:latest\nUSER node\nHEALTHCHECK CMD true\n');
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['DKL-DI-0001']);
    expect(classify(r)).toBe('covered');
  });
});

describe('in-toto', () => {
  const run = async () => (await import('./in-toto.js')).runInToto(job());
  const LINK = JSON.stringify({ signed: { _type: 'link', name: 'build', materials: { 'a.c': { sha256: '0' } }, products: { a: { sha256: '1' } }, byproducts: { return_value: 0 } } });

  it('a layout it cannot verify -> analysis_incomplete gap, not a clean supply chain', async () => {
    argv(/^find \/scan-target -name \*\.layout /, '/scan-target/root.layout\n');
    argv(/^find \/scan-target -name \*\.link$/, '/scan-target/build.link\n');
    file('/scan-target/build.link', LINK);
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('root.layout');
    expect(classify(r)).toBe('gap');
  });

  it('links only (positive control) -> analysed, covered', async () => {
    argv(/^find \/scan-target -name \*\.layout /, '');
    argv(/^find \/scan-target -name \*\.link$/, '/scan-target/build.link\n');
    file('/scan-target/build.link', LINK.replace('"return_value":0', '"return_value":2'));
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['INTOTO-STEP-FAILED']);
    expect(classify(r)).toBe('covered');
  });
});

describe('flyway', () => {
  const run = async () => (await import('./flyway.js')).runFlyway(job());

  it('no migration could be read -> errored', async () => {
    argv(/^find /,'/scan-target/db/migrations/V1__a.sql\n');
    expect(classify(await run())).toBe('errored');
  });

  it('one readable (positive control), one not -> finding kept, gap', async () => {
    argv(/^find /,'/scan-target/db/migrations/V1__a.sql\n/scan-target/db/migrations/V2__b.sql\n');
    file('/scan-target/db/migrations/V1__a.sql', 'BEGIN;\nGRANT ALL ON t TO app;\nCOMMIT;\n');
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toContain('FLYWAY-PRIVILEGE-ESCALATION');
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('all readable -> covered', async () => {
    argv(/^find /,'/scan-target/db/migrations/V1__a.sql\n');
    file('/scan-target/db/migrations/V1__a.sql', 'BEGIN;\nGRANT ALL ON t TO app;\nCOMMIT;\n');
    expect(classify(await run())).toBe('covered');
  });
});

describe('wiremock', () => {
  const run = async () => (await import('./wiremock.js')).runWireMock(job());

  it('matched JSON with no stub (only __files bodies) -> analysis_incomplete gap', async () => {
    argv(/^find /,'/scan-target/wm/__files/body.json\n');
    file('/scan-target/wm/__files/body.json', '{"id": 1, "name": "x"}');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('no mapping could be parsed -> errored', async () => {
    argv(/^find /,'/scan-target/wm/mappings/a.json\n');
    file('/scan-target/wm/mappings/a.json', '{ not json');
    expect(classify(await run())).toBe('errored');
  });

  it('a stub (positive control) -> its finding, covered', async () => {
    argv(/^find /,'/scan-target/wm/mappings/a.json\n');
    file('/scan-target/wm/mappings/a.json', '{"request":{"method":"GET","urlPattern":"/.*"},"response":{"status":200}}');
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toContain('WIREMOCK-PERMISSIVE-URL');
    expect(classify(r)).toBe('covered');
  });
});

describe('pact', () => {
  const run = async (contracts: string[]) =>
    (await import('./pact.js')).runPact(job({ detectedSpecs: { pactContracts: contracts } } as Partial<ScanJobData>));

  it('no contract could be parsed -> errored', async () => {
    file('/scan-target/pacts/a-pact.json', '{ nope');
    expect(classify(await run(['pacts/a-pact.json']))).toBe('errored');
  });

  it('contracts with no interactions -> analysis_incomplete gap', async () => {
    file('/scan-target/pacts/a-pact.json', '{"consumer":{"name":"c"},"provider":{"name":"p"},"messages":[{"description":"m"}]}');
    const r = await run(['pacts/a-pact.json']);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('an interaction (positive control) -> its finding, covered', async () => {
    file('/scan-target/pacts/a-pact.json', JSON.stringify({ consumer: { name: 'c' }, provider: { name: 'p' }, interactions: [{ description: 'get user', request: { method: 'GET', path: '/u', headers: { Authorization: 'Bearer abc123' } }, response: { status: 404 } }] }));
    const r = await run(['pacts/a-pact.json']);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['PACT-HARDCODED-AUTH']);
    expect(classify(r)).toBe('covered');
  });
});

describe('gatling', () => {
  const run = async () => (await import('./gatling.js')).runGatling(job({ targetUrl: 'http://app.example/' }));
  const stats = (total: number, ko: number) => JSON.stringify({ stats: { numberOfRequests: { total, ok: total - ko, ko } } });

  it('only simulations (nothing run, no results) -> analysis_incomplete gap', async () => {
    argv(/^find /,'/scan-target/src/simulations/Basic.scala\n');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('a stats.json that fails to parse -> errored', async () => {
    argv(/^find /,'/scan-target/gatling/stats.json\n');
    file('/scan-target/gatling/stats.json', '{ truncated');
    expect(classify(await run())).toBe('errored');
  });

  it('a report of 0 requests -> analysis_incomplete gap', async () => {
    argv(/^find /,'/scan-target/gatling/stats.json\n');
    file('/scan-target/gatling/stats.json', stats(0, 0));
    expect(classify(await run())).toBe('gap');
  });

  it('a report with requests (positive control) -> its finding, covered', async () => {
    argv(/^find /,'/scan-target/gatling/stats.json\n');
    file('/scan-target/gatling/stats.json', stats(100, 30));
    const r = await run();
    expect(r.findings.map((f) => [f.ruleId, f.severity])).toEqual([['GATLING-HIGH-ERROR-RATE', 'critical']]);
    expect(classify(r)).toBe('covered');
  });
});
