/**
 * Release version consistency.
 *
 * `backend/package.json` is the single version source for a Code Hardener release.
 * Every other manifest that carries a version (CLI, dashboard, Node and Python SDKs,
 * the Helm chart, and the MCP server's self-reported version) must match it, so a
 * user who reads any one of them learns which release they are running.
 *
 * Bump procedure: change `backend/package.json`, then make this test pass, then add
 * a `CHANGELOG.md` entry for the same version.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { CODEHARDENER_VERSION } from './version.js';

const REPO = path.resolve(__dirname, '../..');
const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');

const SOURCE = JSON.parse(read('backend/package.json')).version as string;

describe('release version consistency', () => {
  it('backend/package.json carries a semver version', () => {
    expect(SOURCE).toMatch(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/);
  });

  it.each(['cli/package.json', 'dashboard/package.json', 'sdks/node/package.json'])(
    '%s matches the source version',
    (rel) => {
      expect(JSON.parse(read(rel)).version).toBe(SOURCE);
    },
  );

  it('sdks/python/pyproject.toml matches the source version', () => {
    const m = read('sdks/python/pyproject.toml').match(/^version\s*=\s*"([^"]+)"/m);
    expect(m?.[1]).toBe(SOURCE);
  });

  it('the Helm chart version and appVersion match the source version', () => {
    const chart = read('helm/codehardener/Chart.yaml');
    expect(chart.match(/^version:\s*(\S+)/m)?.[1]).toBe(SOURCE);
    expect(chart.match(/^appVersion:\s*"?([^"\s]+)"?/m)?.[1]).toBe(SOURCE);
  });

  it('src/version.ts resolves to the source version at runtime', () => {
    expect(CODEHARDENER_VERSION).toBe(SOURCE);
  });

  // Every surface that reports which release produced it. Each must take the version
  // from src/version.ts, never a literal: in 0.2.0 the SSE server, three SARIF driver
  // versions, the GitLab SAST scanner version, the Markdown footer and /health's
  // fallback still said 0.1.0.
  it.each([
    'backend/src/mcp-server.ts',
    'backend/src/services/mcp/sse-transport.ts',
    'backend/src/services/reports/sarif-generator.ts',
    'backend/src/services/reports/gitlab-sast-generator.ts',
    'backend/src/services/reports/markdown-generator.ts',
    'backend/src/routes/health.routes.ts',
  ])('%s reports the version from src/version.ts, with no hardcoded release literal', (rel) => {
    const src = read(rel);
    expect(src).toMatch(/import \{ CODEHARDENER_VERSION \} from '(\.\.\/)*(\.\/)?version\.js';/);
    // The only version literal allowed is the SARIF SPEC version ('2.1.0', next to
    // `$schema`), which is the format's version, not ours.
    const literals = [...src.matchAll(/version:\s*['"](\d+\.\d+\.\d+)['"]/g)].map((m) => m[1]);
    expect(literals).toEqual(rel.endsWith('sarif-generator.ts') ? ['2.1.0'] : []);
    expect(src).not.toMatch(/Code Hardener v\d+\.\d+\.\d+/);
    expect(src).not.toMatch(/npm_package_version/);
  });


  // The shipped clients. `codehardener --version` printed a
  // literal 0.1.0 and the Python, Node and Go SDKs sent 0.1.0 in their User-Agent
  // while every manifest said 0.2.0. The CLI (cli/src/version.ts) and the Python
  // SDK (codehardener/_version.py) now READ their manifest; the Node SDK
  // (fetch-only) and the Go SDK (Go modules have no manifest version) keep one
  // exported constant each, pinned here.
  it.each([
    ['cli/src/index.ts', /\.version\(\s*['"]\d/],
    ['sdks/python/codehardener/__init__.py', /__version__\s*=\s*["']/],
    ['sdks/python/codehardener/client.py', /codehardener-python\/\d/],
    ['sdks/node/src/index.ts', /sdk-node\/\d/],
    ['sdks/go/codehardener.go', /codehardener-go\/\d/],
  ] as const)('%s carries no hardcoded release literal', (rel, literal) => {
    expect(read(rel)).not.toMatch(literal);
  });

  it('the CLI takes its version from its manifest', () => {
    expect(read('cli/src/index.ts')).toMatch(/\.version\(CLI_VERSION\)/);
    expect(read('cli/src/version.ts')).toMatch(/readFileSync\(new URL\('\.\.\/package\.json', import\.meta\.url\)/);
  });

  it('the Node SDK constant and the Go SDK constant are the source version', () => {
    expect(read('sdks/node/src/index.ts').match(/export const SDK_VERSION = '([^']+)'/)?.[1]).toBe(SOURCE);
    expect(read('sdks/node/src/index.ts')).toMatch(/const USER_AGENT = `@codehardener\/sdk-node\/\$\{SDK_VERSION\}`/);
    expect(read('sdks/go/codehardener.go').match(/\bVersion\s*=\s*"([^"]+)"/)?.[1]).toBe(SOURCE);
    expect(read('sdks/go/codehardener.go')).toMatch(/userAgent = "codehardener-go\/" \+ Version/);
  });

  it('CHANGELOG.md has an entry for the source version', () => {
    expect(read('CHANGELOG.md')).toMatch(new RegExp(`^## ${SOURCE.replace(/\./g, '\\.')}\\b`, 'm'));
  });
});
