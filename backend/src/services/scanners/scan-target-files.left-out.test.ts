/**
 * The file inventory says what it left out ("nothing hidden", 2026-11-15).
 *
 * Measured 2026-11-15 before this change, on the fixture below with real git
 * and the real `find` (enumerateScanTargetFiles): the inventory listed 5 of the
 * fixture's 13 files (plus .git) and the `_file_inventory` row said only "N total files (M
 * source code)"; the untracked `node_modules/`, `web/node_modules/`,
 * `build/out.js`, the tracked `vendor/lib.go`, the root `reports/` and every
 * file of `.git/` appeared nowhere in the scan result.
 *
 * The test holds the two listings to each other: every file of the target is
 * either in the inventory or counted by exactly one left-out rule.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, readdirSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { enumerateScanTargetFiles, inventoryLeftOut, inventoryRuleId } from './scan-target-files.js';
import { clearTrackedFilesCache } from './tracked-files.js';
import { DEFAULT_EXCLUDED_DIRS } from './file-walk.js';
import { fileInventoryAuditRow, collectFileInventory } from './pipeline.js';

const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();

const TRACKED = ['README.md', 'src/app.py', 'build/tracked.py', 'vendor/lib.go', 'docs/reports/x.md', 'reports/old.json'];
const UNTRACKED = [
  'node_modules/a/index.js', 'node_modules/a/package.json', 'node_modules/b.js',
  'web/node_modules/c/index.js', 'build/out.js', 'reports/scan.md', 'src/new.py',
];

let base: string;
let repo: string;

function write(rel: string): void {
  const full = path.join(repo, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, `// ${rel}\n`);
}

function allFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) out.push(...allFiles(p));
    else out.push(p);
  }
  return out;
}

beforeAll(() => {
  base = mkdtempSync(path.join(tmpdir(), 'ch-inventory-left-out-'));
  repo = path.join(base, 'repo');
  for (const f of [...TRACKED, ...UNTRACKED]) write(f);
  if (!hasGit) return;
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { stdio: 'ignore' });
  git('init', '-q');
  git('add', '-f', ...TRACKED);
  git('-c', 'user.email=t@example.test', '-c', 'user.name=t', 'commit', '-q', '-m', 'fixture');
  clearTrackedFilesCache();
});
afterAll(() => { if (base) rmSync(base, { recursive: true, force: true }); });

const byRule = (list: Awaited<ReturnType<typeof inventoryLeftOut>>) => Object.fromEntries(list.map((e) => [e.rule, e]));

describe.skipIf(!hasGit)('inventoryLeftOut (real git, real find)', () => {
  it('counts, per rule, the files the inventory did not list', async () => {
    const inv = await enumerateScanTargetFiles(repo);
    expect(inv.status).toBe('ok');
    const rel = inv.paths.map((p) => path.relative(repo, p)).sort();
    expect(rel).toEqual(['README.md', 'build/tracked.py', 'docs/reports/x.md', 'src/app.py', 'src/new.py']);

    const left = byRule(await inventoryLeftOut(repo));
    expect(left['file-inventory.skip-dir-node-modules']).toMatchObject({ count: 4, unit: 'files', examples: ['node_modules', 'web/node_modules'] });
    expect(left['file-inventory.skip-dir-build']).toMatchObject({ count: 1, examples: ['build'] });
    // A tracked file under a dependency directory is not kept by the inventory: counted.
    expect(left['file-inventory.skip-dir-vendor']).toMatchObject({ count: 1, examples: ['vendor'] });
    expect(left['file-inventory.root-reports']).toMatchObject({ count: 2, examples: ['reports'] });
    expect(left['file-inventory.skip-dir-dist']).toMatchObject({ count: 0 });
    expect(left['file-inventory.skip-dir-dist'].examples).toBeUndefined();
    expect(left['file-inventory.skip-dir-dot-git'].count).toBeGreaterThan(0);
  });

  it('lists every rule, and inventory + left out = every file of the target, each once', async () => {
    const list = await inventoryLeftOut(repo);
    expect(list.map((e) => e.rule).sort()).toEqual(
      [...[...DEFAULT_EXCLUDED_DIRS].map((n) => inventoryRuleId(n)), 'file-inventory.root-reports'].sort());
    const inv = await enumerateScanTargetFiles(repo);
    const leftTotal = list.reduce((n, e) => n + (e.count ?? 0), 0);
    expect(inv.paths.length + leftTotal).toBe(allFiles(repo).length);
  });

  it('a cut listing says its counts are lower bounds', async () => {
    const list = await inventoryLeftOut(repo, 2);
    expect(list.every((e) => e.what.includes('At least this many: the listing stopped at 2 files.'))).toBe(true);
    // ...and says it where the signed attestation reads it (review claim 9).
    expect(list.every((e) => e.countKind === 'lower-bound')).toBe(true);
    expect(list.reduce((n, e) => n + (e.count ?? 0), 0)).toBeLessThanOrEqual(2);
  });

});

describe('the _file_inventory row carries them', () => {
  it('fileInventoryAuditRow puts inventory.leftOut on evidence.leftOut', () => {
    const leftOut = [{ rule: 'file-inventory.skip-dir-build', what: 'w', why: 'y', source: 's', count: 1, unit: 'files' }];
    const row = fileInventoryAuditRow({
      totalFiles: 3, sourceFiles: 2, byExtension: {}, byLanguage: {}, status: 'ok', paths: [], leftOut,
    });
    expect(row.evidence?.leftOut).toEqual(leftOut);
  });

  it('a failed inventory carries none (a failed run reports nothing as left out)', () => {
    const row = fileInventoryAuditRow({
      totalFiles: 0, sourceFiles: 0, byExtension: {}, byLanguage: {}, status: 'failed', paths: [],
      leftOut: [{ rule: 'x', what: 'w', why: 'y', source: 's', count: 1, unit: 'files' }],
    });
    expect(row.evidence?.leftOut).toBeUndefined();
  });

  it.skipIf(!hasGit)('collectFileInventory measures them on the real target', async () => {
    const inv = await collectFileInventory(repo);
    expect(inv.totalFiles).toBe(5);
    expect(byRule(inv.leftOut ?? [])['file-inventory.skip-dir-node-modules'].count).toBe(4);
  });
});
