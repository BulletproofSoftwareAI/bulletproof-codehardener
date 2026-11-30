/**
 * gitleaks must always be told how to run its own `git log`.
 *
 * gitleaks reads history by starting `git log -p -U0 ...` itself. `git log -p`
 * runs a diff driver's `textconv` program by default, and the driver is the
 * scanned repository's (`diff.<driver>.textconv` in its .git/config, chosen by
 * its .gitattributes). Measured 2026-11-14 with gitleaks 8.30.1 / git 2.52.1 in
 * the scanner image on a checkout whose textconv only creates a marker file:
 *
 *   gitleaks detect                       (standard profile)  -> the program ran
 *   gitleaks detect --log-opts=--all      (deep profiles)     -> the program ran
 *   gitleaks detect --log-opts=<GITLEAKS_LOG_OPTIONS>         -> did not run; same 2 commits scanned
 *
 * `--text` (measured 2026-11-15, same image): a `.gitattributes` line `a.py -diff`
 * hid a.py's fake token from the history without it; with it the token is reported.
 *
 * This file pins the argv. That the options stop the program with real git, and
 * read the same history, is spawn/git-config-commands.test.ts (it imports the
 * same constant).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const calls = vi.hoisted(() => ({ argv: [] as { file: string; args: readonly string[] }[] }));

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: readonly string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    calls.argv.push({ file, args });
    cb(null, file === 'gitleaks' ? '[]\n' : '/scan-target/a.txt\n', '');
  },
}));

const target = vi.hoisted(() => ({ git: true }));
vi.mock('fs', () => ({ existsSync: (p: string) => target.git && p === '/scan-target/.git' }));

import { runGitleaks, GITLEAKS_LOG_OPTIONS } from './gitleaks.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = (profile: string) => ({ scanId: 's', projectId: 'p', userId: 'u', profile, branch: 'main', scanners: ['gitleaks'] }) as ScanJobData;
const gitleaksArgs = () => calls.argv.find((c) => c.file === 'gitleaks')!.args;

describe('gitleaks: the options of its own git log', () => {
  beforeEach(() => { calls.argv.length = 0; target.git = true; });

  it.each(['quick', 'standard', 'comprehensive', 'supply-chain', 'full', 'deep'])('profile %s: one --log-opts, with no textconv, no external diff, no signature check, the whole history', async (profile) => {
    await runGitleaks(job(profile));
    const opts = gitleaksArgs().filter((a) => a.startsWith('--log-opts'));
    expect(opts).toHaveLength(1);
    const given = opts[0].slice('--log-opts='.length).split(' ');
    expect(given).toEqual([...GITLEAKS_LOG_OPTIONS]);
    for (const needed of ['--no-textconv', '--no-ext-diff', '--no-show-signature', '--text', '--full-history', '--all']) expect(given, needed).toContain(needed);
    // gitleaks splits the value at spaces: no option may carry one, and none comes from the scan.
    for (const o of given) expect(o).toMatch(/^--[a-z-]+$/);
  });

  it('a git checkout is never read with --no-git (that would skip the history)', async () => {
    await runGitleaks(job('standard'));
    expect(gitleaksArgs()).not.toContain('--no-git');
    expect(gitleaksArgs().slice(0, 3)).toEqual(['detect', '--source', '/scan-target']);
  });

  it('a target without .git is read with --no-git and no log options (git mode read nothing there)', async () => {
    target.git = false;
    await runGitleaks(job('standard'));
    expect(gitleaksArgs()).toContain('--no-git');
    expect(gitleaksArgs().filter((a) => a.startsWith('--log-opts'))).toEqual([]);
  });
});
