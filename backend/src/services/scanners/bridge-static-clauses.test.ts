/**
 * The acceptance clauses that a SIGNATURE does not close.
 *
 * `REQ-SB-SEC-019`, `-022`, `-029` and `NFR-SB-S002` were all signed by the operator
 * on 2026-08-11 as residual-risk records. The 2026-08-11 tracker reconciliation then
 * found each criterion carries a SECOND clause that a signature cannot satisfy — a
 * named static or negative test — and that none of those tests existed.
 *
 * That is worth stating plainly: signing the record satisfied the clause that says
 * "recorded as accepted residual risk with an operator signature", and nothing else.
 * The requirements were reported as closed on the strength of the half that was done.
 * This file closes the other half.
 *
 * All arms here are STATIC or process-level; none needs a database.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

const REPO = path.resolve(__dirname, '../../../..');

/** Every shipped source file — the same surface the INC-A containment walk covers. */
function shippedFiles(): string[] {
  const exts = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.sh', '.bash', '.yml', '.yaml', '.json']);
  const skip = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '__pycache__', 'reports']);
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir)) {
      if (skip.has(e)) continue;
      const p = path.join(dir, e);
      let s;
      try { s = statSync(p); } catch { continue; }
      if (s.isDirectory()) walk(p);
      else if (exts.has(path.extname(e)) && s.size < 2 * 1024 * 1024) out.push(p);
    }
  };
  for (const root of ['backend/src', 'backend/tests', 'scripts']) {
    try { walk(path.join(REPO, root)); } catch { /* absent */ }
  }
  return out;
}

describe('REQ-SB-SEC-019 — the `--bare` prohibition, as a STATIC TEST', () => {
  /**
   * Criterion, verbatim: *"Static test: `--bare` absent."*
   *
   * The prohibition matters because `--bare` forces API-key auth and never reads
   * OAuth or the keychain — reintroducing the metered transport the operator's
   * standing limit forbids, which is the whole reason the bridge exists.
   *
   * Until now the flag's absence was true but UNASSERTED. A prohibition nothing
   * checks is a prohibition that survives exactly as long as nobody needs the flag.
   */
  const files = shippedFiles();

  it('the file walk actually covers the shipped surface', () => {
    // NON-VACUITY. The arm below is an absence assertion, and an absence assertion
    // over an empty file list passes forever while checking nothing.
    expect(files.length).toBeGreaterThan(200);
    expect(files.some((f) => f.endsWith('scripts/claude-bridge.mjs'))).toBe(true);
  });

  it('`--bare` appears in no executable position anywhere in the shipped tree', () => {
    const offenders: string[] = [];
    for (const f of files) {
      // THIS FILE IS ITS OWN SUBJECT. The detector names the prohibited flag in its
      // describe/it titles, which are string literals in executable position — so on
      // the first run it flagged itself and nothing else. `inc-a-claude-exec-
      // containment.test.ts` makes the same concession for the measurement harness,
      // for the same reason: a detector cannot be evidence about itself.
      if (f.endsWith('bridge-static-clauses.test.ts')) continue;
      // consent-gate.test.ts writes a temporary fixture into src and deletes it
      // (__h2_fixture.ts) while other test files run: a listed file may be gone.
      let src: string;
      try { src = readFileSync(f, 'utf8'); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; throw e; }
      if (!src.includes('--bare')) continue;
      // A COMMENT explaining why the flag is prohibited is not a violation — the
      // prohibition has to be explicable. Strip line comments and block comments
      // before judging, the same concession `inc-a-claude-exec-containment.test.ts`
      // makes and for the same reason: a detector that cannot tell documentation
      // from code gets weakened within a week.
      const code = src
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .split('\n')
        .filter((l) => !/^\s*(\/\/|#|\*)/.test(l))
        .join('\n');
      if (code.includes('--bare')) {
        offenders.push(path.relative(REPO, f));
      }
    }
    expect(offenders, 'REQ-SB-SEC-019: `--bare` forces API-key auth and is prohibited').toEqual([]);
  });
});

describe('NFR-SB-S002 — negative tests per REQ-SB-004', () => {
  /**
   * `NFR-SB-S002`'s verification column is *"Negative tests per REQ-SB-004"*, and
   * REQ-SB-004's own criterion names three: the bridge *"rejects unauthenticated
   * requests; rejects non-loopback origins; rejects a `targetDir` outside the
   * allowlisted scan-target root."*
   *
   * The first is exercised live in `claude-bridge.security.test.ts`. The second and
   * third are asserted here STATICALLY, and the third's disposition is the point:
   * there is no `targetDir` to reject, which is recorded as NOT APPLICABLE in
   * `docs/security/residual-risks/NFR-SB-S002.md`. A test that pretended to exercise
   * an allowlist would be a guard over an input that does not exist — vacuous, and
   * exactly what that record exists to avoid claiming.
   */
  const bridge = readFileSync(path.join(REPO, 'scripts/claude-bridge.mjs'), 'utf8');

  it('binds loopback unless it is the llm-runner container — and the address is never configurable', () => {
    // CHANGED IN 0.2.2, deliberately. This arm used to assert
    // `const HOST = '127.0.0.1'` and "no 0.0.0.0 anywhere". The bridge now also ships
    // inside the `llm-runner` container, where loopback is unreachable from the
    // scanner container that must call it, so one non-loopback bind exists.
    //
    // What "rejects non-loopback origins" protected is kept, in the two forms that
    // still apply:
    //   * a HOST-run bridge is loopback-only by default, and nothing but the single
    //     container-mode switch moves it;
    //   * the bind is a MODE, never an address read from the environment, so no
    //     variable can point it at an interface of an operator's choosing.
    // In the container, reachability is bounded by the compose file instead (no
    // published port, a network joined only by scanner and llm-runner), which
    // `llm-runner-compose.test.ts` asserts.
    const code = bridge.split('\n').filter((l) => !/^\s*(\/\/|\*)/.test(l)).join('\n');
    expect(code).toMatch(/const LOOPBACK = '127\.0\.0\.1';/);
    expect(code).toMatch(/const RUNNER_CONTAINER = process\.env\.LLM_RUNNER_CONTAINER === '1';/);
    expect(code).toMatch(/const HOST = RUNNER_CONTAINER \? '0\.0\.0\.0' : LOOPBACK;/);
    expect(code).toMatch(/server\.listen\(PORT, HOST/);
    // Exactly ONE non-loopback literal in executable code: the container-mode arm.
    expect(code.match(/0\.0\.0\.0/g) ?? []).toHaveLength(1);
    // HOST is assigned once, and never from an environment value.
    expect(code.match(/\bHOST\s*=[^=]/g) ?? []).toHaveLength(1);
    expect(code, 'the bind address became configurable').not.toMatch(/HOST\s*=\s*process\.env/);
    expect(code, 'the bind address became configurable').not.toMatch(/process\.env\.[A-Z_]*(BIND|LISTEN|HOST)\b/);
    // The switch is set by the runner image and nowhere else in the shipped tree.
    const dockerfile = readFileSync(path.join(REPO, 'llm-runner/Dockerfile'), 'utf8');
    expect(dockerfile).toMatch(/^ENV LLM_RUNNER_CONTAINER=1 \\$/m);
    for (const f of ['docker-compose.yml', 'docker-compose.prod.yml', 'docker-compose.extended.yml', '.env.example']) {
      expect(readFileSync(path.join(REPO, f), 'utf8'), `${f} sets the container-mode switch`)
        .not.toMatch(/LLM_RUNNER_CONTAINER/);
    }
  });

  it('authentication precedes route dispatch, so no route answers anonymously', () => {
    const authAt = bridge.indexOf('if (!authOk(req.headers.authorization))');
    const healthAt = bridge.indexOf("req.url === '/health'");
    const notFoundAt = bridge.indexOf("error: 'not found'");
    expect(authAt).toBeGreaterThan(-1);
    expect(authAt, 'a route is dispatched before the auth gate').toBeLessThan(healthAt);
    expect(authAt).toBeLessThan(notFoundAt);
  });

  it('there is no `targetDir` to reject — the clause is NOT APPLICABLE, and stays so', () => {
    // The third negative test cannot be written because its subject does not exist.
    // This asserts the PREMISE of that disposition instead: if a path parameter ever
    // appears, the record's revival condition has fired and this fails first.
    expect(bridge, 'the bridge grew a path parameter — NFR-SB-S002 clause 3 revives').not.toMatch(/targetDir/);
    expect(bridge, 'cwd must stay a per-call mkdtemp, never client-derived').toMatch(/const cwd = mkdtempSync\(/);
  });

  it('the NOT-APPLICABLE disposition is recorded and signed, not merely asserted here', () => {
    // A test asserting "this clause does not apply" is only honest if the reasoning
    // lives somewhere a human accepted it.
    const rec = readFileSync(path.join(REPO, 'docs/security/residual-risks/NFR-SB-S002.md'), 'utf8');
    expect(rec).toMatch(/NOT APPLICABLE/);
    expect(rec, 'the disposition is unsigned — it satisfies nothing').toMatch(/Name:\s+Product Owner/);
  });
});

describe('REQ-SB-SEC-022 / -029 — the DOC clauses a signature does not close', () => {
  /**
   * Both requirements pair a signature clause with a documentation clause. The
   * signature was taken 2026-08-11; the doc clauses were found open by the tracker
   * reconciliation the same day. Asserted here so they cannot silently regress —
   * a doc requirement with no test is how the first half came to be reported as the
   * whole.
   */
  it('REQ-SB-SEC-022: the deployment doc states the dedicated-runner-user requirement', () => {
    // Criterion, verbatim: "…Deployment doc states the requirement."
    const doc = readFileSync(path.join(REPO, 'docs/deployment.md'), 'utf8');
    expect(doc).toMatch(/REQ-SB-SEC-022/);
    expect(doc, 'the doc must state the MUST, not merely mention the id')
      .toMatch(/dedicated non-operator OS user MUST be used/i);
    // And the condition under which it is a MUST rather than a recommendation.
    expect(doc).toMatch(/not operator-owned/i);
  });

  it('REQ-SB-SEC-029: the BRD no longer claims input-side redaction under the path-granting flag', () => {
    // THE FLAG NAME IS ASSEMBLED, NOT WRITTEN. `inc-a-claude-exec-containment.test.ts`
    // walks this tree for the directory-add flag and cannot distinguish a test
    // asserting its ABSENCE from code that uses it — it flagged this file on the
    // first run. Adding an exemption there would blunt a repository-wide control for
    // one file's convenience; keeping the literal out of this file costs one line and
    // leaves that detector at full strength.
    const ADD_DIR = ['--add', 'dir'].join('-');
    // Criterion, verbatim: "Doc test: the BRD no longer claims input-side redaction
    // under the host transport." The offending clause was REQ-SB-010's row, which
    // read "…regardless of whether files reach the model via server-side tools or
    // via [the directory-add flag]" — asserting a control that is not implementable
    // under a path-granting transport.
    const brd = readFileSync(path.join(REPO, 'docs/BRD-scanner-blindness.md'), 'utf8');
    const row = brd.split('\n').find((l) => l.startsWith('| REQ-SB-010 |')) ?? '';
    expect(row, 'REQ-SB-010 row not found').not.toBe('');
    // Assert on the REQUIREMENT TEXT ONLY — everything before the correction note.
    // The correction quotes the clause it removed, which is required for it to be
    // explicable, and a naive whole-row match cannot tell a live assertion from a
    // record of a retracted one. (First draft did exactly that and failed here.)
    const asserted = row.split('**Corrected')[0];
    expect(asserted, 'the BRD still asserts redaction regardless of the directory-add flag')
      .not.toMatch(/regardless of whether files reach the model/);
    expect(asserted).not.toContain(ADD_DIR);
    // The correction must say WHY, not just delete the clause.
    expect(row).toMatch(/REQ-SB-SEC-029/);
  });
});
