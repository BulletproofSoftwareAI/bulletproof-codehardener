/**
 * scancode-toolkit and mutmut are installed from hash-pinned locks, like the other Python tools.
 *
 * Measured 2026-11-15 (pip-compile 7.6.2 on pip 26.2.1, Python 3.12.16, in images FROM the
 * scanner image's base digest): scancode-venv.txt (72 pins) and mutmut.txt (19 pins) resolve
 * byte-identical on linux/arm64 and linux/amd64; every pinned release was uploaded before
 * 2026-11-01 (the 14-day rule; PyPI upload_time, each cap named in the .in). Images built from
 * the locks (chiso-py-proof-*: arm64 and amd64, and with --no-build-isolation) passed
 * `pip check`, ran `scancode --license` on an MIT fixture (mit, 0 scan errors) and
 * `mutmut run` on a fixture (6 killed, 5 survived).
 * Before: `pip install 'scancode-toolkit==32.0.2' 'click~=8.1.0' 'pluggy>=1.6,<1.7'` and
 * `pip3 install mutmut` resolved their closures at build time, from artefacts nothing verified.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const BACKEND = path.resolve(__dirname, '../../..');
const REQ = path.join(BACKEND, 'scanner-requirements');
const dockerfile = readFileSync(path.join(BACKEND, 'Dockerfile.scanner'), 'utf8');
const read = (f: string) => readFileSync(path.join(REQ, f), 'utf8');
const SHA256_LINE = /^\s+--hash=sha256:[0-9a-f]{64}(\s|\\|$)/;

/** name -> { version, hashes } for every `name==version` entry of a pip-compile lock. */
function lock(text: string) {
  const out = new Map<string, { version: string; hashes: number }>();
  let current = '';
  for (const line of text.split('\n')) {
    const pin = /^([A-Za-z0-9_.-]+)==(\S+)/.exec(line);
    if (pin) { current = pin[1].toLowerCase(); out.set(current, { version: pin[2], hashes: 0 }); continue; }
    if (SHA256_LINE.test(line) && current) out.get(current)!.hashes++;
    else if (/^[A-Za-z0-9]/.test(line)) throw new Error(`not a pinned entry: ${line}`);
  }
  return out;
}

describe.each(['scancode-venv', 'mutmut'])('%s.txt', (name) => {
  const pins = lock(read(`${name}.txt`));
  it('every entry is pinned to one version and carries at least one sha256', () => {
    expect(pins.size).toBeGreaterThan(0);
    for (const [pkg, { hashes }] of pins) expect(hashes, pkg).toBeGreaterThan(0);
  });
});

describe('the locks keep what the image depends on', () => {
  const scancode = lock(read('scancode-venv.txt'));
  const mutmut = lock(read('mutmut.txt'));
  const inputLines = (f: string) => read(f).split('\n').map((l) => l.replace(/#.*/, '').trim());

  it('scancode-venv: scancode 32.0.2, click on 8.1, pluggy on 1.6, setuptools below 81 (pkg_resources)', () => {
    expect(scancode.get('scancode-toolkit')?.version).toBe('32.0.2');
    expect(scancode.get('click')?.version).toMatch(/^8\.1\./);
    expect(scancode.get('pluggy')?.version).toMatch(/^1\.6\./);
    expect(Number(scancode.get('setuptools')?.version.split('.')[0])).toBeLessThan(81);
    const input = inputLines('scancode-venv.in');
    for (const line of ['scancode-toolkit==32.0.2', 'click~=8.1.0', 'pluggy>=1.6,<1.7', 'setuptools', '-c scancode-venv-setuptools.txt', '-c scancode-venv-bootstrap.txt']) {
      expect(input).toContain(line);
    }
  });

  it('scancode-venv agrees with the bootstrap and setuptools locks installed before it', () => {
    for (const f of ['scancode-venv-bootstrap.txt', 'scancode-venv-setuptools.txt']) {
      for (const [pkg, { version }] of lock(read(f))) {
        if (scancode.has(pkg)) expect(scancode.get(pkg)!.version, `${f}: ${pkg}`).toBe(version);
      }
    }
  });

  it('mutmut: 3.8.1 (the interface mutmut.ts drives), and every package shared with pytest.txt on its version', () => {
    expect(mutmut.get('mutmut')?.version).toBe('3.8.1');
    expect(inputLines('mutmut.in')).toContain('-c pytest.txt');
    const pytest = lock(read('pytest.txt'));
    let shared = 0;
    for (const [pkg, { version }] of pytest) {
      if (!mutmut.has(pkg)) continue;
      shared++;
      expect(mutmut.get(pkg)!.version, pkg).toBe(version);
    }
    expect(shared).toBeGreaterThan(0);
  });
});

describe('Dockerfile.scanner installs them with --require-hashes', () => {
  const at = (s: string) => { const i = dockerfile.indexOf(s); expect(i, s).toBeGreaterThan(-1); return i; };

  it('scancode: bootstrap, setuptools, then the closure, built without fetching unhashed build tools', () => {
    const bootstrap = at('/opt/scancode-venv/bin/pip install --no-cache-dir --require-hashes -r /app/scanner-requirements/scancode-venv-bootstrap.txt');
    const setuptools = at('/opt/scancode-venv/bin/pip install --no-cache-dir --require-hashes -r /app/scanner-requirements/scancode-venv-setuptools.txt');
    const closure = at('/opt/scancode-venv/bin/pip install --no-cache-dir --require-hashes --no-build-isolation -r /app/scanner-requirements/scancode-venv.txt');
    expect(bootstrap).toBeLessThan(setuptools);
    expect(setuptools).toBeLessThan(closure);
    expect(dockerfile).not.toMatch(/scancode-venv\/bin\/pip install[^\n]*'scancode-toolkit/);
  });

  it('mutmut: from its lock, before pytest.txt', () => {
    const m = at('RUN pip3 install --no-cache-dir --require-hashes -r /app/scanner-requirements/mutmut.txt --break-system-packages');
    expect(m).toBeLessThan(at('RUN pip3 install --no-cache-dir --require-hashes -r /app/scanner-requirements/pytest.txt --break-system-packages'));
    expect(dockerfile).not.toMatch(/pip3 install --no-cache-dir mutmut /);
  });
});
