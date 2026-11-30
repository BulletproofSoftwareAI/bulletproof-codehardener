/**
 * Every shipped client reports the release version, and every
 * copy of it agrees. The CLI printed a hardcoded 0.1.0 from `--version`, and the
 * Python, Node and Go SDKs sent 0.1.0 in their User-Agent, while every manifest
 * said 0.2.0. This file runs the real CLI and checks it prints the release
 * version from cli/package.json. The SDK and source-literal checks live with the
 * other release checks, in backend/src/version-consistency.test.ts.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { CLI_VERSION } from './version.js';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO = path.resolve(CLI, '..');
const read = (p: string) => readFileSync(path.join(REPO, p), 'utf8');
const pkgVersion = (p: string) => (JSON.parse(read(p)) as { version: string }).version;
const RELEASE = pkgVersion('backend/package.json');

describe('one release version across the CLI and SDKs', () => {
  it('CLI_VERSION is cli/package.json, which is the release version', () => {
    expect(CLI_VERSION).toBe(pkgVersion('cli/package.json'));
    expect(CLI_VERSION).toBe(RELEASE);
  });

  it('`codehardener --version` prints it (the real entry point, run as a process)', () => {
    const out = execFileSync(path.join(CLI, 'node_modules/.bin/tsx'), [path.join(CLI, 'src/index.ts'), '--version'], {
      encoding: 'utf8',
    });
    expect(out.trim()).toBe(RELEASE);
  });
});
