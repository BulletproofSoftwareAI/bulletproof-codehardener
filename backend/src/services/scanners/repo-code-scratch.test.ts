/**
 * The per-adapter registry of scratch paths (repo-code-scratch.ts): what an adapter claims is the only
 * temporary path the chokepoint sends to, or accepts from, the repo-runner for it.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { claimRepoCodeScratch, claimedRepoCodeScratch, clearRepoCodeScratch } from './repo-code-scratch.js';

beforeEach(() => clearRepoCodeScratch());

describe('claimRepoCodeScratch', () => {
  it('records the root under the temporary directory and returns the path unchanged', () => {
    const dir = path.join(tmpdir(), 'aflpp-AbC123');
    expect(claimRepoCodeScratch('aflpp', dir)).toBe(dir);
    // A path deeper in it claims its root: that is the unit the runner transports.
    expect(claimRepoCodeScratch('aflpp', path.join(dir, 'seeds', 'seed1'))).toBe(path.join(dir, 'seeds', 'seed1'));
    const file = path.join(tmpdir(), 'artillery-report-1.json');
    claimRepoCodeScratch('aflpp', file);
    expect(claimedRepoCodeScratch('aflpp')).toEqual([dir, file].sort());
  });

  it('refuses a path that is not a clean absolute path under the temporary directory', () => {
    for (const p of ['/etc/passwd', '/app/keys', tmpdir(), `${tmpdir()}/`, `${tmpdir()}/a/../../etc`, 'relative/dir', `${tmpdir()}/x\0y`, `${tmpdir()}-sibling/x`]) {
      expect(() => claimRepoCodeScratch('aflpp', p), JSON.stringify(p)).toThrow(/claimRepoCodeScratch/);
    }
    expect(() => claimRepoCodeScratch('', path.join(tmpdir(), 'x'))).toThrow(/no adapter id/);
    expect(claimedRepoCodeScratch('aflpp')).toEqual([]);
  });

  it('one adapter never sees another adapter\'s claims', () => {
    claimRepoCodeScratch('jest', path.join(tmpdir(), 'jest-report-1'));
    claimRepoCodeScratch('pytest', path.join(tmpdir(), 'pytest-1'));
    expect(claimedRepoCodeScratch('jest')).toEqual([path.join(tmpdir(), 'jest-report-1')]);
    expect(claimedRepoCodeScratch('pytest')).toEqual([path.join(tmpdir(), 'pytest-1')]);
    expect(claimedRepoCodeScratch('aflpp')).toEqual([]);
    expect(claimedRepoCodeScratch('__proto__')).toEqual([]);
  });

  it('clear forgets every claim (the scan\'s runner session started or ended)', () => {
    claimRepoCodeScratch('jest', path.join(tmpdir(), 'jest-report-1'));
    clearRepoCodeScratch();
    expect(claimedRepoCodeScratch('jest')).toEqual([]);
  });
});
