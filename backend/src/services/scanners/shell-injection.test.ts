/**
 * Shell-injection regression suite for the scanner adapters.
 *
 * REAL processes, no `child_process` mock. Every tool an adapter runs is a tiny
 * `#!/bin/sh` fake placed FIRST on PATH: it records its argv (NUL-separated, so
 * an element containing a newline or a quote survives intact) and prints the
 * minimal output its adapter parses. Hostile values are then fed through the
 * three attacker-influenced channels:
 *
 *   - targetUrl / authConfig.loginUrl      (project config)
 *   - containerImage                       (project config)
 *   - file and directory NAMES under /scan-target (the scanned repo is untrusted)
 *
 * Every payload tries to `touch` a MARKER file. The assertions are:
 *   1. the MARKER is never created — nothing was interpreted by a shell; and
 *   2. the hostile value reached the fake tool as exactly ONE argv element, or
 *      the adapter refused it loudly (`success: false`) before running anything.
 *
 * `/scan-target` does not exist on a dev host, so repo file names are planted
 * through a fake `find` (the adapters' own discovery step) or through
 * `detectedSpecs` / `openapiSpecPath`, which is where they come from in
 * production too.
 *
 * Only `extended-image.js` is mocked — the gate that skips a scanner when its
 * binary is absent from the default image. Nothing on the exec path is mocked.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

import { runDalfox } from './dalfox.js';
import { runFfuf } from './ffuf.js';
import { runLocust } from './locust.js';
import { runSqlmap } from './sqlmap.js';
import { runRESTler } from './restler.js';
import { runDockle } from './dockle.js';
import { runGrype } from './grype.js';
import { runTrivy } from './trivy.js';
import { runCosign } from './cosign.js';
import { runSpectral } from './spectral.js';
import { runHadolint } from './hadolint.js';
import { runNewman } from './newman.js';
import { runArtillery } from './artillery.js';
import { runDotenvLinter } from './dotenv-linter.js';
import { runAllure } from './allure.js';
import { TOOL_ENV_TEST_PASS } from './tool-env.js';
import { runFalco } from './falco.js';
import { runPact } from './pact.js';
import { __testOnly } from './spawn/chokepoint.js';

const ROOT = mkdtempSync(join(tmpdir(), 'ch-shellinj-'));
const BIN = join(ROOT, 'bin');
const ARGV_DIR = join(ROOT, 'argv');
const MARKER_DIR = join(ROOT, 'marker');
const MARKER = join(MARKER_DIR, 'MARKER');
const ORIGINAL_PATH = process.env.PATH;

/** The minimal stdout each adapter can parse. Tools not listed print nothing. */
const FAKE_OUTPUT: Record<string, string> = {
  locust: '[]',
  dockle: '{"summary":{"fatal":0,"warn":0,"info":0,"skip":0,"pass":0},"details":[]}',
  grype: '{"matches":[]}',
  trivy: '{"Results":[]}',
  spectral: '[]',
  hadolint: '[]',
  cosign: 'Verification for image -- The following checks were performed',
};
const FAKE_TOOLS = [
  'dalfox', 'ffuf', 'locust', 'sqlmap', 'python3', 'dockle', 'grype', 'trivy', 'cosign',
  'spectral', 'hadolint', 'newman', 'artillery', 'dotenv-linter', 'allure', 'cat', 'find',
];

function writeFake(name: string): void {
  const out = FAKE_OUTPUT[name] ?? '';
  const body = [
    '#!/bin/sh',
    // One file per invocation; NUL-separated so any byte in an element survives.
    `printf '%s\\0' "$@" > "${ARGV_DIR}/${name}.$$"`,
    name === 'find'
      ? 'if [ -n "$FAKE_FIND_OUTPUT" ]; then printf \'%s\\n\' "$FAKE_FIND_OUTPUT"; fi'
      : out ? `printf '%s' '${out}'` : ':',
    'exit 0',
    '',
  ].join('\n');
  const p = join(BIN, name);
  writeFileSync(p, body);
  chmodSync(p, 0o755);
}

/** Every argv vector the named fake tool was invoked with, oldest first. */
function argvOf(tool: string): string[][] {
  return readdirSync(ARGV_DIR)
    .filter((f) => f.startsWith(`${tool}.`))
    .map((f) => {
      const raw = readFileSync(join(ARGV_DIR, f), 'utf8');
      const parts = raw.split('\0');
      parts.pop(); // trailing terminator
      return parts;
    });
}

/** Remove the regular files directly inside `dir` (the dirs here hold nothing else). */
function clearDir(dir: string): void {
  for (const f of readdirSync(dir)) unlinkSync(join(dir, f));
}

function job(overrides: Partial<ScanJobData> = {}): ScanJobData {
  return {
    scanId: 'shell-injection',
    projectId: 'p',
    userId: 'u',
    profile: 'full',
    branch: 'main',
    scanners: [],
    ...overrides,
  } as ScanJobData;
}

/**
 * Asserts the security property for one run: no MARKER, and either a loud
 * refusal or the hostile value delivered to `tool` as exactly one element.
 */
function expectContained(
  result: ScannerResult,
  tool: string,
  expectedElement: string,
  opts: { allowRefusal: boolean },
): void {
  expect(existsSync(MARKER), `a shell interpreted the payload: ${MARKER} was created`).toBe(false);
  expect(readdirSync(MARKER_DIR)).toEqual([]);

  const vectors = argvOf(tool);
  if (vectors.length === 0) {
    expect(opts.allowRefusal, `${tool} never ran and the value was not refused: ${JSON.stringify(result)}`).toBe(true);
    expect(result.success, 'a refused input must be a loud failure, never a clean pass').toBe(false);
    expect(result.error ?? '').toMatch(/refused to run/);
    return;
  }
  const hits = vectors.flat().filter((el) => el === expectedElement);
  expect(hits.length, `${tool} argv did not carry the value as one element: ${JSON.stringify(vectors)}`)
    .toBeGreaterThanOrEqual(1);
}

/** Payloads with spaces; the marker path is absolute so cwd is irrelevant. */
const SPACED = (prefix: string): Record<string, string> => ({
  'command substitution $()': `${prefix}$(touch ${MARKER})`,
  'backticks': `${prefix}\`touch ${MARKER}\``,
  'semicolon': `${prefix};touch ${MARKER}`,
  'mixed quotes': `${prefix}"';touch ${MARKER};'`,
  'newline': `${prefix}\ntouch ${MARKER}`,
});
/**
 * The same attacks with no whitespace at all (`${IFS}` is the shell's own
 * separator), so a validator that rejects spaces cannot be what saves us.
 */
const IFS = '$' + '{IFS}';
const UNSPACED = (prefix: string): Record<string, string> => ({
  'command substitution $() (no spaces)': `${prefix}$(touch${IFS}${MARKER})`,
  'backticks (no spaces)': `${prefix}\`touch${IFS}${MARKER}\``,
  'semicolon (no spaces)': `${prefix};touch${IFS}${MARKER}`,
  'mixed quotes (no spaces)': `${prefix}"';touch${IFS}${MARKER};'`,
});
const URL_PAYLOADS = SPACED('http://x/');
const URL_PAYLOADS_ALL = { ...URL_PAYLOADS, ...UNSPACED('http://x/') };
const IMAGE_PAYLOADS = { ...UNSPACED('alpine:3.20'), ...SPACED('alpine:3.20') };
/** File names: no newline (a newline splits a `find` result into two names). */
const NAME_PAYLOADS = (dir: string, suffix: string): Record<string, string> => {
  const all = { ...SPACED(`${dir}/a`), ...UNSPACED(`${dir}/a`) };
  delete all.newline;
  return Object.fromEntries(Object.entries(all).map(([k, v]) => [k, `${v}${suffix}`]));
};

beforeAll(() => {
  // The fake `find` prints what this variable holds; a tool gets only the
  // allow-listed environment, so it is named here.
  TOOL_ENV_TEST_PASS.add('FAKE_FIND_OUTPUT');
  mkdirSync(BIN, { recursive: true });
  mkdirSync(ARGV_DIR, { recursive: true });
  mkdirSync(MARKER_DIR, { recursive: true });
  for (const t of FAKE_TOOLS) writeFake(t);
  process.env.PATH = `${BIN}:${ORIGINAL_PATH}`;
  __testOnly.trustTestDir(BIN); // fixture dir: exempt from the chokepoint's writable-root rule
});

afterAll(() => {
  process.env.PATH = ORIGINAL_PATH;
  delete process.env.FAKE_FIND_OUTPUT;
  TOOL_ENV_TEST_PASS.delete('FAKE_FIND_OUTPUT');
});

beforeEach(() => {
  clearDir(ARGV_DIR);
  clearDir(MARKER_DIR);
  delete process.env.FAKE_FIND_OUTPUT;
});

afterEach(() => {
  delete process.env.FAKE_FIND_OUTPUT;
});

describe('fake-tool harness is live (negative control)', () => {
  it('a real /bin/sh DOES create the marker from the same payload — the probe can see an injection', async () => {
    const { execSync } = await import('child_process');
    execSync(`echo ${URL_PAYLOADS['command substitution $()']}`, { stdio: 'ignore' });
    expect(existsSync(MARKER)).toBe(true);
    clearDir(MARKER_DIR);
  });

  it('the fake tools record argv as NUL-separated elements', async () => {
    const { execFileSync } = await import('child_process');
    execFileSync('dalfox', ['one', 'two words', 'a\nb']);
    expect(argvOf('dalfox')).toEqual([['one', 'two words', 'a\nb']]);
  });
});

describe('targetUrl never reaches a shell', () => {
  for (const [name, url] of Object.entries(URL_PAYLOADS_ALL)) {
    it(`dalfox — ${name}`, async () => {
      const r = await runDalfox(job({ targetUrl: url }));
      expectContained(r, 'dalfox', url, { allowRefusal: name === 'newline' });
    });

    it(`ffuf — ${name}`, async () => {
      const r = await runFfuf(job({ targetUrl: url }));
      expectContained(r, 'ffuf', `${url.replace(/\/+$/, '')}/FUZZ`, { allowRefusal: name === 'newline' });
    });

    it(`locust (--host) — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = '/scan-target/locustfile.py';
      const r = await runLocust(job({ targetUrl: url }));
      expectContained(r, 'locust', url, { allowRefusal: name === 'newline' });
    });

    it(`sqlmap (target and login URL) — ${name}`, async () => {
      const r = await runSqlmap(job({
        targetUrl: url,
        authConfig: { loginUrl: url, username: 'u', password: 'p', usernameField: 'user', passwordField: 'pass' },
      } as Partial<ScanJobData>));
      expectContained(r, 'sqlmap', url, { allowRefusal: name === 'newline' });
    });
  }

  it('a newline in the URL is refused loudly, never a clean pass', async () => {
    const r = await runDalfox(job({ targetUrl: URL_PAYLOADS.newline }));
    expect(r.success).toBe(false);
    expect(r.skipped).not.toBe(true);
    expect(r.error).toMatch(/control character/);
    expect(argvOf('dalfox')).toEqual([]);
  });

  it('restler takes host/port from the PARSED URL and refuses an invalid one loudly', async () => {
    const ok = await runRESTler(job({ targetUrl: 'http://api.example:8443/', openapiSpecPath: 'openapi.json' }));
    expect(existsSync(MARKER)).toBe(false);
    const fuzz = argvOf('python3').find((v) => v.includes('fuzz-lean'));
    expect(fuzz, JSON.stringify(ok)).toBeDefined();
    expect(fuzz!.slice(fuzz!.indexOf('--target_ip'), fuzz!.indexOf('--target_ip') + 4))
      .toEqual(['--target_ip', 'api.example', '--target_port', '8443']);

    const bad = await runRESTler(job({ targetUrl: 'not a url', openapiSpecPath: 'openapi.json' }));
    expect(bad.success).toBe(false);
    expect(bad.error).toMatch(/refused to run/);
  });

  it('a non-http(s) scheme that slips past the old prefix check is refused', async () => {
    const r = await runSqlmap(job({ targetUrl: 'httpx://evil' }));
    expect(r.success).toBe(false);
    expect(argvOf('sqlmap')).toEqual([]);
  });
});

describe('containerImage never reaches a shell', () => {
  for (const [name, image] of Object.entries(IMAGE_PAYLOADS)) {
    // Whitespace / control characters are refused (no image reference has them);
    // everything else must arrive as ONE argv element.
    const refusable = /\s/.test(image);

    it(`dockle — ${name}`, async () => {
      const r = await runDockle(job({ containerImage: image }));
      expectContained(r, 'dockle', image, { allowRefusal: refusable });
    });

    it(`grype (image scan) — ${name}`, async () => {
      const r = await runGrype(job({ containerImage: image }));
      expectContained(r, 'grype', image, { allowRefusal: refusable });
    });

    it(`trivy (image scan) — ${name}`, async () => {
      const r = await runTrivy(job({ containerImage: image }));
      expectContained(r, 'trivy', image, { allowRefusal: refusable });
    });

    it(`cosign — ${name}`, async () => {
      const r = await runCosign(job({ containerImage: image }));
      expectContained(r, 'cosign', image, { allowRefusal: refusable });
    });
  }

  it('an image reference that would parse as a tool OPTION is refused', async () => {
    const r = await runGrype(job({ containerImage: '--help' }));
    expect(r.success).toBe(false);
    expect(argvOf('grype').flat()).not.toContain('--help');
  });
});

describe('file and directory names from the untrusted repo never reach a shell', () => {
  // The locustfile is chosen from the scan's file walk by its name, so the
  // hostile part is a directory: the path still reaches locust's argv whole.
  for (const [name, path] of Object.entries(NAME_PAYLOADS('/scan-target', '/locustfile.py'))) {
    it(`locust (-f <locustfile>) — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = path;
      const r = await runLocust(job({ targetUrl: 'http://target.example/' }));
      expectContained(r, 'locust', path, { allowRefusal: false });
    });
  }

  for (const [name, path] of Object.entries(NAME_PAYLOADS('/scan-target', '/Dockerfile'))) {
    it(`hadolint — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = path;
      const r = await runHadolint(job());
      expectContained(r, 'hadolint', path, { allowRefusal: false });
    });
  }

  for (const [name, path] of Object.entries(NAME_PAYLOADS('/scan-target', '/.env'))) {
    it(`dotenv-linter — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = path;
      const r = await runDotenvLinter(job());
      expectContained(r, 'dotenv-linter', path, { allowRefusal: false });
    });
  }

  for (const [name, path] of Object.entries(NAME_PAYLOADS('/scan-target', '/artillery.yml'))) {
    it(`artillery — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = path;
      const r = await runArtillery(job({ targetUrl: 'http://target.example/' }));
      expectContained(r, 'artillery', path, { allowRefusal: false });
    });
  }

  for (const [name, path] of Object.entries(NAME_PAYLOADS('/scan-target', '/allure-results'))) {
    it(`allure (results dir) — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = path;
      const r = await runAllure(job());
      expectContained(r, 'allure', path, { allowRefusal: false });
    });
  }

  for (const [name, path] of Object.entries(NAME_PAYLOADS('/scan-target', '-falco.yaml'))) {
    it(`falco (cat <rule file>) — ${name}`, async () => {
      process.env.FAKE_FIND_OUTPUT = path;
      const r = await runFalco(job());
      expectContained(r, 'cat', path, { allowRefusal: false });
    });
  }

  for (const [name, rel] of Object.entries(NAME_PAYLOADS('dir', '.yaml'))) {
    it(`spectral (openapiSpecPath) — ${name}`, async () => {
      const r = await runSpectral(job({ openapiSpecPath: rel }));
      expectContained(r, 'spectral', `/scan-target/${rel}`, { allowRefusal: false });
    });

    it(`newman (detected Postman collection) — ${name}`, async () => {
      const r = await runNewman(job({ detectedSpecs: { postmanCollections: [rel] } } as Partial<ScanJobData>));
      expectContained(r, 'newman', `/scan-target/${rel}`, { allowRefusal: false });
    });

    it(`pact (cat <detected contract>) — ${name}`, async () => {
      const r = await runPact(job({ detectedSpecs: { pactContracts: [rel] } } as Partial<ScanJobData>));
      expectContained(r, 'cat', `/scan-target/${rel}`, { allowRefusal: false });
    });

    it(`restler (--api_spec) — ${name}`, async () => {
      const r = await runRESTler(job({ openapiSpecPath: rel }));
      expectContained(r, 'python3', `/scan-target/${rel}`, { allowRefusal: false });
    });
  }
});
