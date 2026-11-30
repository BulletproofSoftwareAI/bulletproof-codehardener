/**
 * REQ-SB-SEC-070 — the 1 MB cap is the compensating control, so it gets a test.
 *
 * THE VULNERABILITY. `gray-matter@4.0.3` pulls `js-yaml@3.15.1`, which carries the
 * `!!omap` quadratic-complexity DoS (CVE-2026-59870). There is no 3.x backport —
 * `^3.15.1` is the ceiling, and the version that closed Dependabot #26
 * (GHSA-5p4m-2wfm-xmqj) closed a DIFFERENT advisory. The reach path is
 * `prompts.routes.ts` -> `prompts.controller.ts` -> `file-parser.ts:197`
 * `matter(content)`.
 *
 * WHICH ACCEPTANCE ROUTE THIS TAKES, and why it is the second one. The criterion
 * offers two: prove the payload "does not produce super-linear parse time", OR
 * implement a compensating control (it names "input size cap" explicitly) and
 * cover it with a test.
 *
 * The measurement (`docs/analysis/req-sb-sec-070-measurement-2026-08-11.md`) found
 * three payload shapes under the cap all parsing LINEARLY, and identified why: the
 * installed `resolveYamlOmap` tracks seen keys in an object with `_hasOwnProperty`,
 * an O(1) lookup, not the vulnerable `indexOf` array scan. That is evidence, and it
 * is NOT route one. Three shapes failing to reproduce is a failed reproduction, not
 * a proof of absence, and discharging a MUST on "I could not make it fail" is the
 * exact move this codebase keeps catching.
 *
 * So: route two. The cap already existed and was load-bearing but UNTESTED — which
 * is the gap the criterion's second clause names. These arms make it a control
 * rather than an accident.
 *
 * WHAT IS AND IS NOT DEMONSTRATED RED. The first two arms describe behaviour that
 * already worked; they document the control, they do not demonstrate a defect. The
 * arm that earns its place is the CEILING GUARD — raising `maxFileSize` fails it,
 * which is precisely the change that would silently retire the compensating control
 * this requirement is discharged on. Negative control run and recorded in the
 * commit.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { FileParser } from './file-parser.js';

let dir: string;

beforeAll(() => {
  // INSIDE process.cwd(), deliberately. `FileParser.validateFile` calls
  // `safePath(process.cwd(), filePath)` (`file-parser.ts:411`), which throws for
  // anything resolving outside it — so a fixture in `os.tmpdir()` is rejected by
  // that guard before the size cap is ever consulted, and the arms below would be
  // testing the wrong control. Found by the non-vacuity arm, which is what it is
  // for.
  dir = mkdtempSync(path.join(process.cwd(), '.omap-cap-'));
});
afterAll(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } });

/** An `!!omap` frontmatter payload of roughly `bytes` size. */
function omapDoc(bytes: number): string {
  const rows: string[] = [];
  let size = 0;
  for (let i = 0; size < bytes; i++) {
    const row = `  - k${i}: v`;
    rows.push(row);
    size += row.length + 1;
  }
  return `---\nx: !!omap\n${rows.join('\n')}\n---\nbody\n`;
}

describe('REQ-SB-SEC-070 — input size cap gates the js-yaml omap path', () => {
  it('CEILING GUARD: the cap is not raised above 1 MB', () => {
    // THE ARM THAT MATTERS. REQ-SB-SEC-070 is discharged on this cap bounding the
    // unpatched parser. Raising it retires the compensating control while every
    // other test stays green — so the number itself is asserted, not just its
    // effect. If a future change genuinely needs larger inputs, the requirement
    // must be re-argued, not silently widened.
    const cfg = (new FileParser() as unknown as { config: { maxFileSize: number } }).config;
    expect(cfg.maxFileSize, 'the REQ-SB-SEC-070 compensating control was widened').toBeLessThanOrEqual(1024 * 1024);
  });

  it('rejects an oversized omap payload BEFORE it reaches the parser', async () => {
    const file = path.join(dir, 'huge.md');
    writeFileSync(file, omapDoc(1024 * 1024 + 4096));
    const res = await new FileParser().parseFile(file);
    expect(res.success).toBe(false);
    expect(res.errors.map((e) => e.code)).toContain('FILE_TOO_LARGE');
  });

  it('NON-VACUITY: an ordinary document still parses', async () => {
    // Without this, a cap set to zero would pass every arm above while breaking
    // the feature outright — the always-refuse failure mode the SEC-020 `.ssh`
    // guard was reworked to avoid.
    const file = path.join(dir, 'ok.md');
    writeFileSync(file, `---\ntitle: hello\n---\n\nWrite me a prompt.\n`);
    const res = await new FileParser().parseFile(file);
    expect(res.success, 'the cap is refusing ordinary input').toBe(true);
  });

  it('a sub-cap omap payload parses in bounded time', async () => {
    // Supporting evidence, deliberately NOT the discharge. Asserted generously
    // because a wall-clock threshold is machine-dependent; it exists to fail loudly
    // if a dependency bump reintroduces the quadratic form of resolveYamlOmap,
    // where ~10^5 keys would take seconds to minutes rather than milliseconds.
    const file = path.join(dir, 'sub-cap.md');
    writeFileSync(file, omapDoc(900 * 1024));
    // CPU time this process spent on the parse (the wait for a CPU on a busy host
    // is not the parse's cost); nothing else runs in this test file meanwhile.
    const c0 = process.cpuUsage();
    await new FileParser().parseFile(file);
    const c = process.cpuUsage(c0);
    expect((c.user + c.system) / 1000, 'omap parse looks super-linear — check the js-yaml version').toBeLessThan(5000);
  });
});
