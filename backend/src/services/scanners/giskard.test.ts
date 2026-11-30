/**
 * giskard's scan script, run for real with python3: after it changes into the
 * repository, nothing the repository holds can be imported. The script runs
 * as `python3 -I -c '<script>'`; with `-c`, Python would put the current
 * directory (`""`) first on sys.path, and `-I` is what keeps it off. A line
 * that puts `""` or the target back on sys.path would let the next import
 * giskard does load the repository's module of that name.
 *
 * The test captures the command the adapter runs, takes the script out of it,
 * points its chdir at a temporary "repository" that holds a module which
 * writes a marker when imported, and runs it with the same `python3 -I`. A
 * stand-in `giskard` module (in sys.modules only, never on sys.path) records
 * sys.path from inside scan() and imports that module name. Expected: the
 * import fails, no marker, and sys.path holds neither `""` nor the target.
 * Positive control: the same script with `sys.path.insert(0, "")` after the
 * chdir writes the marker.
 *
 * Without python3 on the host the test is skipped with a banner.
 */
import { describe, it, expect, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const seen = vi.hoisted(() => ({ calls: [] as Array<{ file: string; args: string[] }> }));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('./file-walk.js', async (orig) => ({
  ...(await orig<typeof import('./file-walk.js')>()),
  walkFiles: () => [],
  filesMatchingAll: () => ['/scan-target/app.py'],
}));
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    seen.calls.push({ file, args });
    callback?.(null, '{"vulnerabilities": []}', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const HAVE_PYTHON = spawnSync('python3', ['-I', '-c', 'print(1)'], { encoding: 'utf8' }).stdout?.trim() === '1';
if (!HAVE_PYTHON) console.warn('\n[giskard.test] SKIPPED: python3 is not available here, so the scan script was NOT run\n');

/** The script out of the argv `python3 -I -c <script>` (no shell: the script is one argv element). */
function scriptOf(call: { file: string; args: string[] }): string {
  if (call.args.length !== 3 || call.args[0] !== '-I' || call.args[1] !== '-c') {
    throw new Error(`not the expected python3 -I -c argv: ${JSON.stringify(call.args).slice(0, 120)}`);
  }
  return call.args[2];
}

/** Run the script against `target` under `python3 -I`, with a stand-in giskard in sys.modules. */
function runScript(script: string, target: string, out: string) {
  const prelude = [
    'import sys, types, os, json',
    'g = types.ModuleType("giskard")',
    'def scan(**kw):',
    `    open(${JSON.stringify(path.join(out, 'syspath.json'))}, "w").write(json.dumps({"path": sys.path, "cwd": os.getcwd()}))`,
    '    try:',
    '        import rcm_giskard_probe',
    '    except ImportError:',
    '        pass',
    '    class R: issues = []',
    '    return R()',
    'g.scan = scan',
    'sys.modules["giskard"] = g',
    'exec(compile(sys.stdin.read(), "<giskard-script>", "exec"))',
  ].join('\n');
  return spawnSync('python3', ['-I', '-c', prelude], {
    input: script.split('/scan-target').join(target), cwd: out, encoding: 'utf8', timeout: 20000,
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin' },
  });
}

describe.skipIf(!HAVE_PYTHON)(`giskard: the scan script imports nothing from the repository${HAVE_PYTHON ? '' : ' (SKIPPED: no python3)'}`, () => {
  it('after os.chdir into the target, sys.path holds neither "" nor the target, and a repository module is not imported', async () => {
    seen.calls.length = 0;
    await (await import('./giskard.js')).runGiskard({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as never);
    const cmd = seen.calls.find((c) => c.file === 'python3');
    expect(cmd, JSON.stringify(seen.calls.map((c) => c.file))).toBeDefined();
    const script = scriptOf(cmd!);
    expect(script).toContain('os.chdir("/scan-target")');

    const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'giskard-syspath-')));
    try {
      const target = path.join(root, 'target');
      const out = path.join(root, 'out');
      for (const d of [target, out]) mkdirSync(d, { recursive: true });
      const marker = path.join(out, 'MARKER');
      writeFileSync(path.join(target, 'rcm_giskard_probe.py'), `open(${JSON.stringify(marker)}, "w").write("imported from the repository")\n`);

      const r = runScript(script, target, out);
      expect(r.status, r.stderr).toBe(0);
      expect(JSON.parse(r.stdout.trim().split('\n').pop()!)).toHaveProperty('vulnerabilities');
      const seenPath = JSON.parse(readFileSync(path.join(out, 'syspath.json'), 'utf8')) as { path: string[]; cwd: string };
      expect(seenPath.cwd).toBe(target);
      expect(seenPath.path).not.toContain('');
      expect(seenPath.path).not.toContain('.');
      expect(seenPath.path.filter((p) => path.resolve(out, p) === target || path.resolve(out, p).startsWith(`${target}/`))).toEqual([]);
      expect(existsSync(marker), 'a module in the repository was imported').toBe(false);

      // Positive control: put "" back on sys.path after the chdir and the module loads.
      const weakened = script.replace('os.chdir("/scan-target")', 'os.chdir("/scan-target")\nsys.path.insert(0, "")');
      const c = runScript(weakened, target, out);
      expect(c.status, c.stderr).toBe(0);
      expect(existsSync(marker), 'the control must import the repository module').toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
